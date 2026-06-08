import smtplib
import ssl

# SMTP settings
smtp_server = "smtp.gmx.de"
port = 587
username = "der007@gmx.de"
password = "bhdo8Q"

# Create a secure SSL context
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE

try:
    with smtplib.SMTP(smtp_server, port) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(username, password)
        print("Login successful!")
except Exception as e:
    print(f"Login failed: {e}")