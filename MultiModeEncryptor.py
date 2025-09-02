import tkinter as tk 
from tkinter import ttk, messagebox
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pathlib import Path
import os
import base64
import sys, subprocess
# Key management 
BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "keys"
KEYS_DIR.mkdir(parents=True, exist_ok=True)

FERNET_KEY_PATH = KEYS_DIR / "fernet.key"
AESGCM_KEY_PATH = KEYS_DIR / "aesgcm.key"


def open_keys_folder():
    # open the keys/ folder in the OS file browser
    try:
        if sys.platform.startswith("win"):
            os.startfile(KEYS_DIR)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.call(["open", str(KEYS_DIR)])
        else:
            subprocess.call(["xdg-open", str(KEYS_DIR)])
    except Exception as e:
        messagebox.showerror("Open Folder", f"Couldn't open folder:\n{e}")


def load_or_create(path: Path, gen_func):
    try:
        if path.exists():
            return path.read_bytes()
        key = gen_func()
        # Ensure parent exists (defensive)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(key)
        print(f"[keys] generated -> {path}")
        return key
    except Exception as e:
        # Make the failure loud and visible
        from tkinter import messagebox
        messagebox.showerror("Key write error", f"Could not write key:\n{path}\n\n{e}")
        raise

def get_fernet():
    key = load_or_create(FERNET_KEY_PATH, Fernet.generate_key)
    return Fernet(key)

def get_aesgcm():

    def gen32():
        return os.urandom(32)
    key = load_or_create(AESGCM_KEY_PATH, gen32)
    return AESGCM(key)

def generate_fernet_key():
    _ = load_or_create(FERNET_KEY_PATH, Fernet.generate_key)
    msg = f"Fernet key saved to:\n{FERNET_KEY_PATH}\n\nExists: {FERNET_KEY_PATH.exists()}"
    messagebox.showinfo("Fernet Key", msg)

def generate_aesgcm_key():
    _ = load_or_create(AESGCM_KEY_PATH, lambda: os.urandom(32))
    msg = f"AES-GCM key saved to:\n{AESGCM_KEY_PATH}\n\nExists: {AESGCM_KEY_PATH.exists()}"
    messagebox.showinfo("AES-GCM Key", msg)



# Encrypt/Decrypt

def encrypt_fernet(plaintext: str) -> str:
    if not plaintext:
        return ""
    token = get_fernet().encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")

def decrypt_fernet(token: str) -> str:
    if not token:
        return ""
    try:
        out = get_fernet().decrypt(token.encode("utf-8"))
        return out.decode("utf-8")
    except Exception:
        return "Error: Invalid/corrupted text or wrong key."
    
def encrypt_aesgcm(plaintext: str) -> str:
    if not plaintext:
        return ""
    aesgcm = get_aesgcm()
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    blob = nonce + ct
    return base64.urlsafe_b64encode(blob).decode("utf-8")

def decrypt_aesgcm(token: str) -> str:
    if not token:
        return ""
    try:
        aesgcm = get_aesgcm()
        blob = base64.urlsafe_b64decode(token.encode())
        nonce, ct = blob[:12], blob[12:]
        pt = aesgcm.decrypt(nonce, ct, associated_data=None)
        return pt.decode()
    except Exception:
        return "Error: Invalid/corrupted text or wrong key."

# Encoder mode
MINC, MAXC = 32, 126
SPAN = MAXC - MINC + 1 

def _sh(c, n):
    x = ord(c)
    x = MINC + ((x - MINC) % SPAN)
    return chr(MINC + ((x - MINC + n) % SPAN))

def _unsh(c, n):
    x = ord(c)
    x = MINC + ((x - MINC) % SPAN)
    return chr(MINC + ((x - MINC - n) % SPAN))

def toy_encode(s: str) -> str:
    import random
    if not s:
        return ""
    out = []
    for ch in s:
        n = random.randint(1, 9)
        out += [_sh(ch, n), str(n)]
    return "".join(out)

def toy_decode(code: str) -> str:
    code = code.strip()
    if not code:
        return ""
    if len(code) % 2: raise ValueError("Encoded text must be even length (char+digit pairs).")
    out = []; i = 0
    while i < len(code):
        ch, d = code[i], code[i+1]
        if not d.isdigit() or d =="0":
           return "Error: each char must be followed by digit 1-9."
        out.append(_unsh(ch, int(d)))
        i += 2
    return "".join(out)

# GUI
root = tk.Tk()
root.title("Password Encryptor / Decryptor")
root.geometry("760x380")
root.resizable(True, False)
root.columnconfigure(0, weight=1)
root.columnconfigure(1, weight=0)
root.columnconfigure(2, weight=0)
root.columnconfigure(3, weight=0)

mode_var = tk.StringVar(value="fernet")

sidebar = ttk.Frame(root)

sidebar.grid(row=0, column=3, rowspan=999, sticky="n", padx=(12, 16), pady=(10,12))

ttk.Label(sidebar, text="Mode", font=("", 10, "bold")).pack(anchor="w", pady=(0,6))
ttk.Radiobutton(sidebar, text="Fernet (safe)", value="fernet", variable=mode_var).pack(anchor="w", pady=4)
ttk.Radiobutton(sidebar, text="Compact (AES-GCM)", variable=mode_var).pack(anchor="w", pady=4)
ttk.Radiobutton(sidebar, text="Toy Encoder (not safe)", value="toy", variable=mode_var).pack(anchor="w", pady=4)
ttk.Separator(sidebar, orient="horizontal").pack(fill="x", pady=(8,4))
ttk.Button(sidebar, text="Generate Fernet Key", command=generate_fernet_key).pack(anchor="w", pady=2)
ttk.Button(sidebar, text="Generate AES-GCM Key", command=generate_aesgcm_key).pack(anchor="w", pady=2)
ttk.Button(sidebar, text="Open keys/ folder", command=open_keys_folder).pack(anchor="w", pady=(6,0))


lbl_in = ttk.Label(root, text="Text to Encode:")
lbl_out = ttk.Label(root, text="Encrypted text:")
lbl_in.grid(row=0, column=0, sticky="w", padx=10, pady=(10, 2))
lbl_out.grid(row=4, column=0, sticky="w", padx=10, pady=(10,2))

encrypt_label = tk.StringVar(value="Encrypt")
decrypt_label = tk.StringVar(value="Decrypt")
send_label = tk.StringVar(value="Send to Decrypt")

def show_key_paths():
    messagebox.showinfo(
        "Key paths",
        f"BASE_DIR: {BASE_DIR}\nKEYS_DIR: {KEYS_DIR}\n\n"
        f"FERNET_KEY_PATH: {FERNET_KEY_PATH}\nAESGCM_KEY_PATH: {AESGCM_KEY_PATH}"
    )

# In sidebar (under your other buttons):
ttk.Button(sidebar, text="Show key paths", command=show_key_paths).pack(anchor="w", pady=(6,0))

# Encoder


hide_var = tk.BooleanVar(value=False)
enc_entry = ttk.Entry(root, width=58)
enc_entry.grid(row=1, column=0, columnspan=3, sticky="we", padx=10) 


def toggle_hide():
    enc_entry.config(show="*" if hide_var.get() else "")

ttk.Checkbutton(root, text="Hide input", variable=hide_var, command=toggle_hide).grid(row=2, column=0, sticky="w", padx=10)

enc_out = tk.Text(root, height=3, width=62, wrap="word")
enc_out.grid(row=3, column=0, columnspan=3, sticky="we", padx=10, pady=(6,2))

def do_encrypt():
    s = enc_entry.get().strip()
    if not s:
     return messagebox.showinfo("Info", f"Type something to {encrypt_label.get().lower()}.")
    mode = mode_var.get()
    if mode == "fernet":
        res = encrypt_fernet(s)
    elif mode == "aesgcm":
        res = encrypt_aesgcm(s)
    else:
        res = toy_encode(s)
    enc_out.delete("1.0", "end")
    enc_out.insert("1.0", res)
    
def copy_enc():
    data = enc_out.get("1.0", "end").strip()
    if data:
        root.clipboard_clear(); root.clipboard_append(data); root.update()

enc_btns = ttk.Frame(root)
enc_btns.grid(row=2, column=0, columnspan=3, sticky="e", padx=(10, 20), pady=2)

button_frame = ttk.Frame(root)
button_frame.grid(row=2, column=1, columnspan=2, sticky="e", pady=2)

ttk.Button(enc_btns, textvariable=encrypt_label, command=do_encrypt, width=12)\
    .pack(side="left", padx=(0, 8))
ttk.Button(enc_btns, text="Copy", command=copy_enc, width=12)\
    .pack(side="left")

# Decrypt

dec_entry = ttk.Entry(root, width=58)   
dec_entry.grid(row=5, column=0, columnspan=3, sticky="we", padx=10)

dec_out = tk.Text(root, height=3, width=62, wrap="word")
dec_out.grid(row=7, column=0, columnspan=3, sticky="we", padx=10, pady=(6,10))

def do_decrypt():
    c = dec_entry.get().strip()
    if not c:
        return messagebox.showinfo("Info", f"Paste text to {decrypt_label.get().lower()}.")
    mode = mode_var.get()
    if mode == "fernet":
        res = decrypt_fernet(c)
    elif mode == "aesgcm":
        res = decrypt_aesgcm(c)
    else:
        res = toy_decode(c)
    dec_out.delete("1.0", "end")
    dec_out.insert("1.0", res)
def copy_dec():
    data = dec_out.get("1.0", "end").strip()
    if data:
        root.clipboard_clear(); root.clipboard_append(data); root.update()


def send_to_decrypt():
    data = enc_out.get("1.0", "end").strip()
    if not data:
        return messagebox.showinfo("Info", f"Nothing to send. {encrypt_label.get()} something first.")

    dec_entry.delete(0, "end")
    dec_entry.insert(0, data)

    



# Buttons

left_util = ttk.Frame(root)
left_util.grid(row=6, column=0, sticky="w", padx=10, pady=2)
dec_btns = ttk.Frame(root)
dec_btns.grid(row=6, column=0, columnspan=3, sticky="e", padx=(10, 20), pady=2)
ttk.Button(root, textvariable=send_label, command=send_to_decrypt)\
   .grid(row=6, column=0, sticky="w", padx=10, pady=2)
ttk.Button(dec_btns, textvariable=decrypt_label, command=do_decrypt, width=12)\
    .pack(side="left", padx=(0, 8))
ttk.Button(dec_btns, text="Copy", command=copy_dec, width=12)\
    .pack(side="left")



def update_labels():
    is_toy = (mode_var.get() == "toy")
    lbl_in.config(text="Text to Encode:" if is_toy else "Text to Encrypt:")
    lbl_out.config(text="Encoded text:" if is_toy else "Encrypted Text:")
    encrypt_label.set("Encode" if is_toy else "Encrypt")
    decrypt_label.set("Decode" if is_toy else "Decrypt")
    send_label.set("Send to Decode" if is_toy else "Send to Decrypt")

for child in sidebar.winfo_children():
    if isinstance(child, ttk.Radiobutton):
        child.config(command=update_labels)
update_labels()

def show_key_location():
    from tkinter import messagebox
    messagebox.showinfo("Key location", f"Keys will be saved/loaded from:\n{BASE_DIR}")

# e.g., add a small button somewhere
ttk.Button(sidebar, text="Show key folder", command=show_key_location)\
    .pack(anchor="w", pady=(8,0))


def load_or_create(path: Path, gen_func):
    if path.exists():
        return path.read_bytes()
    key = gen_func()
    path.write_bytes(key)
   
    print(f"[keys] generated: {path}")
    return key




root.mainloop()
