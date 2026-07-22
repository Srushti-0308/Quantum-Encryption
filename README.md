# 🔐 Quantum Encryption with Biometric Authentication

A web-based secure file sharing application that combines encryption techniques with facial authentication to enhance data security. This project was developed as part of my final-year engineering project to explore how biometric verification and cryptographic methods can be integrated into a practical file protection system.

The application allows authenticated users to encrypt, upload, and securely access files while demonstrating concepts inspired by quantum cryptography.

---

## 🚀 Project Overview

Traditional password-based systems are vulnerable to attacks such as password theft and unauthorized access. This project addresses those challenges by combining face recognition with encryption, providing an additional layer of security before sensitive files can be accessed.

The project focuses on secure user authentication, encrypted file storage, and controlled file access through a simple web interface.

---

## ✨ Key Features

- Secure user registration and login
- Face recognition-based authentication
- File encryption before storage
- Secure file upload and download
- Session-based key management
- SQLite database for user information
- Responsive Flask web application

---

## 🛠 Technologies Used

| Category | Technologies |
|----------|--------------|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Computer Vision | OpenCV, face_recognition |
| Encryption | Cryptography (Fernet) |
| Libraries | NumPy, Pickle |

---

## 📂 Project Structure

```
Quantum-Encryption/
│
├── app.py
├── templates/
├── static/
├── uploads/
├── encrypted_files/
├── database/
├── models/
├── face_data/
└── README.md
```

---

## ⚙️ Getting Started

### Clone the repository

```bash
git clone https://github.com/Srushti-0308/Quantum-Encryption.git
```

### Navigate to the project folder

```bash
cd Quantum-Encryption
```

### Install the required packages

```bash
pip install -r requirements.txt
```

### Run the application

```bash
python app.py
```

Open your browser and visit:

```
http://127.0.0.1:5000
```

---

## 🔄 How It Works

1. A new user registers through the application.
2. Facial data is captured and stored securely.
3. The user logs in using facial authentication.
4. Files uploaded by authenticated users are encrypted before storage.
5. Encrypted files can only be accessed and decrypted by authorized users.

---

## 📚 What I Learned

Working on this project helped me gain practical experience in:

- Building web applications using Flask
- Implementing secure authentication methods
- Applying encryption techniques for data protection
- Integrating computer vision into real-world applications
- Managing databases and file storage
- Structuring a full-stack Python project

---

## 🔮 Future Improvements

Some enhancements that could be added in the future include:

- Multi-factor authentication
- Cloud storage integration
- Email verification and password recovery
- Audit logs for user activities
- Support for advanced post-quantum cryptographic algorithms

---

## 👩‍💻 About Me

**Srushti Sajjan**

Computer Science Engineering graduate who enjoys building secure software applications using Python, Flask, and modern encryption techniques. This project reflects my interest in cybersecurity, authentication systems, and practical software development.

GitHub: https://github.com/Srushti-0308

LinkedIn: *(www.linkedin.com/in/srushti-sajjan-005172380)*

---

## 📄 License

This project was developed for educational and academic purposes.
