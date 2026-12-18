import os
import qrcode

os.makedirs('demo_qrs', exist_ok=True)

test_samples = [
    ('phishing_gateway_slide11.png', 'http://192.168.1.105:8080/secure-bank/login.php?user=verify'),
    ('kaggle_quishing_316254.png', 'http://atualizacaodedados.online'),
    ('punycode_homoglyph_spoof.png', 'http://раypаl.com-account-verify.xyz/auth/login.php'),
    ('shortener_redirect_wrapper.png', 'http://bit.ly/3xY9zQp'),
    ('credential_authority_injection.png', 'http://chase-bank.com@185.193.124.6/login.html'),
    ('safe_google_benign0.png', 'https://www.google.com'),
    ('safe_upes_portal.png', 'https://www.upes.ac.in'),
    ('wifi_non_url_schema.png', 'WIFI:S:Campus_Secured_Lab;T:WPA;P:CyberSecurity2026;;')
]

for filename, payload in test_samples:
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color='black', back_color='white')
    path = os.path.join('demo_qrs', filename)
    img.save(path)
    print(f"Generated {path}")

print("All demo QRs successfully generated.")
