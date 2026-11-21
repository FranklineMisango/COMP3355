COMP3355 2026 Web Security Assignment

Read COMP3355_2026_Web_Security_Assignment.docx before starting.
Course portal: https://portal.assignment.agenixy.com
Deadline: see the Web Security Assignment activity on Moodle.
Complete all work on the portal. Do not submit a report or files through Moodle.
The portal records seven flags and your score out of 600.

Your account
1. Find your HKU email in passwords.csv. This full email address is your username.
2. Use the RSA private key from Assignment 1. The sheet is encrypted with the
   corresponding public key; it is not your Fuzzing Lab password.
3. In this extracted folder, run with Python 3.9 or later:

   python3 tools/decrypt_password.py --key /path/to/your_private_key.pem --sheet passwords.csv --user yourname@connect.hku.hk

4. Sign in with the displayed initial password and choose a new password of at
   least eight characters when prompted.

The tool uses only the Python standard library. It runs locally and sends
nothing over the network. The encryption is RSA-OAEP-SHA256, as in Fuzzing Lab.
Never upload or share your private key, password or flags.

If your key is in OpenSSH format or protected by a passphrase, work on a local
copy and export it as unencrypted PEM before running the tool. Keep the copy
private and remove it after use. The original Assignment 1 PEM key can normally
be used directly. Do not generate a new key unless the teaching team asks you
to submit a replacement public key.

If your encrypted_password field is empty, your initial password is your email
prefix (the part before @). For example, user1234@connect.hku.hk uses user1234.
Sign in with your full email address and change the password at first sign-in.
You do not need a private key or the decryption tool for an empty row.
If your private key does not match the listed fingerprint, contact the teaching
team for help.
