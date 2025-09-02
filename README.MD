# Multi-Mode Text Encryptor / Decoder

A simple Python GUI tool to **encrypt and decrypt** text using safe cryptographic methods or **encode and decode** text with a reversible toy scheme.  
Built with `tkinter` for the interface and `cryptography` for secure algorithms.

---

## ✨ Features
- **Fernet (safe)** – Symmetric encryption with automatic key management.  
- **AES-GCM (compact & secure)** – Advanced Encryption Standard in GCM mode.  
- **Toy Encoder (not safe)** – A simple reversible scheme for **learning purposes only**.  
- **GUI Goodies**:
  - Hide input toggle (like password fields)  
  - Copy-to-clipboard buttons  
  - Sidebar for switching between modes  

---

## 📦 Requirements & Installation
1. Install **Python 3.9+**  
2. Install the required library:
   ```bash
   pip install cryptography