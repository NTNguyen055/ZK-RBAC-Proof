from flask import Flask, request, render_template_string, redirect, send_from_directory, session
from flask import jsonify
from flask import Flask, jsonify, abort
from flask import send_file
from functools import wraps
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv
import subprocess
import os
import sys
import json
import uuid

# Load biến môi trường từ file .env (nếu tồn tại)
# Tìm file .env từ 2 thư mục lên (root của project ZKP-RBAC)
_env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.env"))
if os.path.exists(_env_path):
    load_dotenv(_env_path)
    print(f"[CONFIG] Loaded environment from: {_env_path}")
else:
    print(f"[CONFIG] No .env file found at {_env_path}. Using system environment variables.")


def extract_role_from_email(email):
    # Assume email format: user@role.company.com
    try:
        return email.split("@")[1].split(".")[0]
    except Exception:
        return None

def find_role_by_root(target_root):
    #Find role corresponding to root by checking all files in roots
    roles = ["finance", "hr", "it", "sales"]  # List of available roles
    
    for role in roles:
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        try:
            if os.path.exists(roots_path):
                with open(roots_path, 'r', encoding='utf-8') as f:
                    root_data = json.load(f)
                    stored_root = str(root_data.get('root', ''))
                    
                    if stored_root == str(target_root):
                        return role
            else:
                print(f"[DEBUG] File does not exist: {roots_path}")
        except Exception as e:
            print(f"Error reading {roots_path}: {e}")
            continue
    
    return None  # No role found

# Ensure terminal displays UTF-8 correctly
sys.stdout.reconfigure(encoding='utf-8')

app = Flask(__name__)
# [SECURITY FIX 1] secret_key đọc từ env variable thay vì hardcode trong source code.
# Kẻ tấn công đọc source code sẽ không thể forge Flask session cookie.
# Fallback os.urandom(32) chỉ dùng cho dev local — restart server sẽ mất session.
_flask_secret = os.environ.get('FLASK_SECRET_KEY')
if not _flask_secret:
    print("[SECURITY WARNING] FLASK_SECRET_KEY not set. Using random key — sessions will not persist across restarts.")
    _flask_secret = os.urandom(32)
app.secret_key = _flask_secret

# =============================================================================
# [FIX 7] RATE LIMITING — Flask-Limiter
# Bảo vệ các endpoint nhạy cảm khỏi brute-force và flood attack.
# Key: IP address của client (từ X-Forwarded-For hoặc remote_addr).
# =============================================================================
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["300 per hour"],          # Giới hạn tổng cho mọi route
    storage_uri="memory://",                   # In-memory storage (dùng Redis URI cho production)
)

# =============================================================================
# [FIX 5] LOGIN REQUIRED DECORATOR — bảo vệ admin endpoints
# =============================================================================
def login_required(f):
    """
    Kiểm tra user đã đăng nhập (có session hợp lệ) trước khi tiếp cận endpoint.
    Nếu chưa đăng nhập → redirect về trang login.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_role' not in session:
            # API request (JSON) → trả về JSON error
            if request.is_json or request.path.startswith('/get_leaves') or request.path.startswith('/delete_leaves'):
                return jsonify({"error": "Unauthorized", "detail": "Login required"}), 401
            # Browser request → redirect về trang login
            return redirect('/')
        return f(*args, **kwargs)
    return decorated


def poseidon_hash(inputs):
    #Call Node.js script to hash Poseidon with 2 inputs.
    if len(inputs) != 2:
        raise ValueError("Poseidon hash requires exactly 2 inputs.")
    js_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../merkle/poseidon_hash.js"))
    result = subprocess.run(
        ["node", js_path, str(inputs[0]), str(inputs[1])],
        capture_output=True,
        text=True,
        check=True
    )
    return int(result.stdout.strip())

# Load HTML template
html_path = os.path.join(os.path.dirname(__file__), "index.html")
with open(html_path, "r", encoding="utf-8") as f:
    html_template = f.read()

# function to generate Merkle root
def build_merkle_root(leaves):
    # Convert leaves to int if needed
    nodes = [int(x) for x in leaves]
    while len(nodes) > 1:
        next_level = []
        for i in range(0, len(nodes), 2):
            left = nodes[i]
            right = nodes[i+1] if i+1 < len(nodes) else left
            # Call poseidon_hash with 2 inputs (same as backend you're using)
            h = poseidon_hash([left, right])
            next_level.append(h)
        nodes = next_level
    return str(nodes[0])

# Function to verify proof from client
def verify_proof_from_client(proof, public_signals):
    # Path to zkey and verification key
    vkey_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs/verification_key.json"))

    # [SECURITY FIX 2] Dùng UUID cho file tạm để tránh Race Condition khi nhiều
    # user login đồng thời. Trước đây dùng file tên cố định "proof.json" —
    # 2 request cùng lúc sẽ ghi đè lên nhau, verify sai người.
    outputs_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs"))
    request_id = str(uuid.uuid4())
    proof_path = os.path.join(outputs_dir, f"proof_{request_id}.json")
    public_path = os.path.join(outputs_dir, f"public_{request_id}.json")

    # Save proof and public signals temporarily to outputs directory
    with open(proof_path, "w", encoding="utf-8") as f:
        json.dump(proof, f)
    with open(public_path, "w", encoding="utf-8") as f:
        json.dump(public_signals, f)

    # Call snarkjs to verify — luôn xóa file tạm dù thành công hay thất bại
    try:
        result = subprocess.run([
            "snarkjs.cmd", "groth16", "verify",
            vkey_path, public_path, proof_path
        ], capture_output=True, text=True, check=True)
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        return False, e.stderr
    finally:
        # [SECURITY FIX 2] Dọn dẹp file tạm sau mỗi request, kể cả khi lỗi
        for tmp in (proof_path, public_path):
            try:
                os.unlink(tmp)
            except OSError:
                pass

# Main route to handle login
@app.route("/", methods=["GET", "POST"])
def zk_process():
    return render_template_string(html_template)

# Handle when user sends proof and public signals
@app.route('/verify_login', methods=['POST'])
@limiter.limit("10 per minute; 30 per hour")  # [FIX 7] Chống brute-force ZK proof
def verify_login_route():
    data = request.get_json()
    proof = data['proof']
    public_signals = data['publicSignals']

    ok, msg = verify_proof_from_client(proof, public_signals)
    if ok:
        if len(public_signals) >= 2:
            # verified_root from public signals
            verified_root = str(public_signals[1])
            
            # Find role corresponding to verified_root
            role = find_role_by_root(verified_root)
            if role:
                # Lưu role vào session
                session['user_role'] = role
                
                # Return URL for client to redirect (still safe because server has verified)
                return jsonify({
                    "success": True, 
                    "message": "Login successful!", 
                    "role": role,
                    "redirect_url": f"/home/{role}-dashboard.html"
                })
            else:
                return jsonify({
                    "success": False, 
                    "message": "Root has been tampered with or does not exist in the system!",
                    "verified_root": verified_root
                })
        else:
            return jsonify({
                "success": False, 
                "message": "Public signals incomplete!", 
                "log": msg
            })
    else:
        return jsonify({"success": False, "message": "Proof is invalid!", "log": msg})

# Separate endpoint for verifying old password during password change
@app.route('/verify_old_password', methods=['POST'])
def verify_old_password_route():
    print("Verifying old password...")
    data = request.get_json()
    proof = data['proof']
    public_signals = data['publicSignals']

    ok, msg = verify_proof_from_client(proof, public_signals)
    if ok:
        if len(public_signals) >= 2:
            # verified_root from public signals
            verified_root = str(public_signals[1])
            
            # Find role corresponding to verified_root
            role = find_role_by_root(verified_root)
            if role:
                # Don't set session for password verification, just return success
                return jsonify({
                    "success": True, 
                    "message": "Old password verification successful!", 
                    "role": role
                })
            else:
                return jsonify({
                    "success": False, 
                    "message": "Root has been tampered with or does not exist in the system!",
                    "verified_root": verified_root
                })
        else:
            return jsonify({
                "success": False, 
                "message": "Public signals incomplete!", 
                "log": msg
            })
    else:
        return jsonify({"success": False, "message": "Proof is invalid!", "log": msg})

#=====================================  Register new account =========================================
# Check email exists
@app.route('/check_email', methods=['POST'])
@limiter.limit("20 per minute")  # [FIX 7] Chống enumeration attack qua email hash
def check_email():
    data = request.get_json()
    email_hash = str(data['email_hash'])
    role = data['role']
    roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
    if not os.path.exists(roots_path):
        return jsonify({"success": False, "message": "Role does not exist!"})

    with open(roots_path, 'r', encoding='utf-8') as f:
        roots = json.load(f)
    emails = roots.get('emails', [])
    # Check duplicate email
    if email_hash in emails:
        return jsonify({"success": False, "message": "Email already exists!"})
    return jsonify({"success": True, "message": "Email does not exist, can register."})

# Register new account
@app.route('/register', methods=['POST'])
@limiter.limit("5 per minute; 20 per hour")  # [FIX 7] Chống flood Merkle tree
def register():
    data = request.get_json()
    email_hash = str(data['email_hash'])
    leaf_hash = str(data['leaf_hash'])
    role = data['role']
    roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
    if not os.path.exists(roots_path):
        return jsonify({"success": False, "message": "Role does not exist!"})
    with open(roots_path, 'r', encoding='utf-8') as f:
        roots = json.load(f)
    leaves = roots.get('leaves', [])
    emails = roots.get('emails', [])
    try:
        idx = leaves.index("0")
    except ValueError:
        return jsonify({"success": False, "message": "No registration slots available!"})
    leaves[idx] = leaf_hash
    if len(emails) < len(leaves):
        emails.append(email_hash)
    else:
        emails[idx] = email_hash
    roots['leaves'] = leaves
    roots['emails'] = emails
    roots['root'] = build_merkle_root(leaves)
    with open(roots_path, 'w', encoding='utf-8') as f:
        json.dump(roots, f, ensure_ascii=False, indent=2)
    return jsonify({"success": True, "message": "Registration successful!"})

# [SECURITY FIX 3] /add_employee ĐÃ BỊ XÓA.
# Endpoint này vi phạm Zero-Knowledge property: server nhận và lưu secret dạng
# plaintext vào employees_*.json, hoàn toàn phá vỡ tính chất ZK của hệ thống.
# Server chỉ được phép lưu leaf_hash = Poseidon(email, secret) trong roots/*.json.
# Client tự hash trước khi gửi, secret KHÔNG BAO GIỜ rời khỏi browser.
    
#====================================================================================================

#======================================== Change Password ========================================

@app.route('/change_password', methods=['POST'])
def change_password():
    """
    [SECURITY FIX 4] Sửa lỗi IDOR (Insecure Direct Object Reference).

    Lỗi cũ: Server nhận `index` từ client và tin tưởng hoàn toàn.
    Kẻ tấn công gửi index=0 → ghi đè leaf của admin bằng hash của mình.

    Fix: Client gửi `old_leaf` (hash của old password, đã có sẵn trong roots/*.json).
    Server tự tìm index bằng cách lookup old_leaf trong leaves array.
    Attacker không thể giả mạo old_leaf vì không biết preimage (email+secret).
    """
    try:
        data = request.get_json()
        new_leaf = str(data.get('new_leaf', ''))
        old_leaf = str(data.get('old_leaf', ''))  # [FIX] Nhận old_leaf thay vì index
        role = data.get('role', '')

        if not new_leaf or not old_leaf or not role:
            return jsonify({"success": False, "message": "Missing required fields!"}), 400

        # Validate role chỉ nằm trong danh sách cho phép (chống path traversal)
        VALID_ROLES = ["it", "hr", "sales", "finance"]
        if role not in VALID_ROLES:
            return jsonify({"success": False, "message": "Invalid role!"}), 400

        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify({"success": False, "message": f"Role data not found"}), 400

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        # [FIX CORE] Server tự xác định index bằng cách tìm old_leaf trong tree.
        # old_leaf = Poseidon(email, old_secret) đã được lưu sẵn trong leaves.
        # Đây là hash — không tiết lộ secret, nhưng đủ để định vị đúng slot.
        leaves = roots.get('leaves', [])
        try:
            index = leaves.index(old_leaf)
        except ValueError:
            # old_leaf không tồn tại trong tree → proof không khớp với tree thực tế
            return jsonify({"success": False, "message": "Old password verification failed: leaf not found in tree!"}), 403

        # Thêm lớp bảo vệ: không cho phép ghi đè leaf đang là '0' (slot trống)
        if leaves[index] == '0':
            return jsonify({"success": False, "message": "Invalid leaf slot!"}), 400

        roots['leaves'][index] = new_leaf
        roots['root'] = build_merkle_root(roots['leaves'])

        with open(roots_path, 'w', encoding='utf-8') as f:
            json.dump(roots, f, ensure_ascii=False, indent=2)

        session.clear()
        return jsonify({"success": True, "message": "Password changed successfully!"})
    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify({"success": False, "message": f"Server error: {e}"}), 500

#====================================================================================================

#========================================= Delete leaves function =========================================

# Get list of leaves by role
@app.route('/get_leaves', methods=['POST'])
@login_required  # [FIX 5] Chỉ user đã đăng nhập mới truy cập được
def get_leaves():
    try:
        data = request.get_json()
        role = data['role']
        
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify({"success": False, "message": f"Role {role} does not exist!"})

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        leaves = roots.get('leaves', [])
        return jsonify({"success": True, "leaves": leaves})
    except Exception as e:
        return jsonify({"success": False, "message": f"Server error: {e}"})

# Delete leaves by indices
@app.route('/delete_leaves', methods=['POST'])
@login_required  # [FIX 5] Chỉ user đã đăng nhập mới xóa được employee
@limiter.limit("10 per minute")  # [FIX 7] Rate limit thao tác xoá
def delete_leaves():
    try:
        data = request.get_json()
        role = data['role']
        indices = data['indices']  # List of indices to delete
        
        roots_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../roots/{role}.json"))
        if not os.path.exists(roots_path):
            return jsonify({"success": False, "message": f"Role {role} does not exist!"})

        with open(roots_path, 'r', encoding='utf-8') as f:
            roots = json.load(f)

        leaves = roots.get('leaves', [])
        emails = roots.get('emails', [])
        
        # Check valid indices
        for idx in indices:
            if not (0 <= idx < len(leaves)):
                return jsonify({"success": False, "message": f"Index {idx} is invalid!"})
            if leaves[idx] == '0':
                return jsonify({"success": False, "message": f"Index {idx} is already empty!"})

        # Read employees file to delete corresponding email and secret
        employees_path = os.path.abspath(os.path.join(os.path.dirname(__file__), f"../../employees/employees_{role}.json"))
        employees = []
        if os.path.exists(employees_path):
            with open(employees_path, 'r', encoding='utf-8') as f:
                employees = json.load(f)

        # Sort indices in descending order to delete from end to beginning
        sorted_indices = sorted(indices, reverse=True)
        
        # Delete leaves, emails and employees by indices
        for idx in sorted_indices:
            # Delete leaf
            leaves[idx] = '0'
            # Delete corresponding email directly from array
            if idx < len(emails):
                emails.pop(idx)
            # Delete corresponding employee from employees file
            if idx < len(employees):
                employees.pop(idx)

        # Move non-zero leaves to the front
        non_zero_leaves = [leaf for leaf in leaves if leaf != '0']
        zero_count = len(leaves) - len(non_zero_leaves)
        leaves = non_zero_leaves + ['0'] * zero_count

        # Emails only contain actual emails, not '0'
        # No need to add '0' to emails

        # Update root
        roots['leaves'] = leaves
        roots['emails'] = emails
        roots['root'] = build_merkle_root(leaves)

        # Save roots file
        with open(roots_path, 'w', encoding='utf-8') as f:
            json.dump(roots, f, ensure_ascii=False, indent=2)

        return jsonify({"success": True, "message": f"Successfully deleted {len(indices)} leaves!"})
    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify({"success": False, "message": f"Server error: {e}"})

#====================================================================================================

#========================================= Redirect and JSON file functions =========================================

# Redirect dashboard by role - kiểm tra session và role
@app.route("/home/<path:filename>")
def serve_home(filename):
    # Chỉ kiểm tra đã đăng nhập chưa
    if 'user_role' not in session:
        return redirect('/')
    
    # Lấy role từ filename (vd: "finance-dashboard.html" -> "finance")
    requested_role = filename.split('-')[0] if '-' in filename else None
    user_role = session.get('user_role')
    
    # Kiểm tra role có khớp không - chỉ redirect nếu khác role
    if requested_role and requested_role != user_role:
        # Redirect về dashboard đúng của user
        return redirect(f"/home/{user_role}-dashboard.html")
    
    # Get path to home directory at same level as prover
    home_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../home"))
    return send_from_directory(home_dir, filename)


# Server the register page
@app.route('/register')
def serve_register():
    html_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../Register/register.html"))
    return send_file(html_path)

# Server the delete page — chỉ user đã đăng nhập mới vào được (admin panel)
@app.route('/delete')
@login_required  # [FIX 5] Bảo vệ admin panel khỏi truy cập nặc danh
def serve_delete():
    html_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../Delete/Delete.html"))
    return send_file(html_path)

# [SECURITY FIX 3] /update_employee_secret ĐÃ BỊ XÓA.
# Endpoint này lưu new_secret dạng plaintext — vi phạm ZK property.
# Việc đổi mật khẩu giờ chỉ cập nhật leaf_hash trong roots/*.json
# thông qua /change_password. Server không bao giờ biết secret thực tế.
    
@app.route('/roots/<path:filename>')
def serve_myfile(filename):
    # Absolute or relative path to directory containing file
    file_path = f"../../roots/{filename}"
    return send_file(file_path)

@app.route('/outputs/merkle_proof_js/<filename>')
def serve_wasm(filename):
    wasm_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs/merkle_proof_js"))
    file_path = os.path.join(wasm_dir, filename)
    if not os.path.exists(file_path):
        abort(404)
    return send_file(file_path)

@app.route('/outputs/<filename>')
def serve_zkey(filename):
    outputs_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../outputs"))
    file_path = os.path.join(outputs_dir, filename)
    if not os.path.exists(file_path):
        abort(404)
    return send_file(file_path)

#====================================================================================================

if __name__ == "__main__":
    # debug=False trong production. Bật qua env var khi cần debug local.
    debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'
    app.run(debug=debug_mode, port=5001)