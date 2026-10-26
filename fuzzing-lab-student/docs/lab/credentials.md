# Accounts and password hand-out

The rules:

* the **username never changes** (the email prefix, e.g.
  `u3622490@connect.hku.hk` → `u3622490`);
* the **password is generated randomly** (`secrets.choice`, 20 characters from
  an unambiguous alphabet — about 116 bits of entropy);
* every student hands in an **RSA public key** once; the tutor encrypts that
  student's password with it;
* the class receives a **credential sheet** (`.xlsx` or `.csv`) and each
  student decrypts their own row with the private key that never leaves their
  machine. No plaintext password is ever sent around.

## 1. Student: create and submit a public key

```bash
ssh-keygen -t rsa -b 3072 -f ~/.ssh/id_rsa_lab -C "u3622490"
cat ~/.ssh/id_rsa_lab.pub          # send this line to the tutor
```

* it must be an **RSA** key — Ed25519/ECDSA cannot do RSA encryption and the
  tool says so explicitly with the command to run instead;
* never send `~/.ssh/id_rsa_lab` (the private key) to anybody;
* if the private key has a passphrase, convert it to an unencrypted PEM file
  before decrypting:

```bash
ssh-keygen -p -m PEM -f ~/.ssh/id_rsa_lab          # convert in place
openssl pkey -in encrypted.pem -out plain.pem      # or strip the passphrase
```

## 2. Tutor: collect keys and write the sheet

### 2.1 Where the keys go

Both places work, and they can be mixed:

1. a **`Public key`** column in `students.xlsx` (any header containing
   "public" and "key" is recognised);
2. a separate sheet (`--public-keys keys.xlsx`) with a username or email column
   plus the key.

### 2.2 Create the accounts and the encrypted sheet

```bash
# host process, direct database access
python3 tools/init_students.py \
  --roster students.xlsx \
  --public-keys keys.xlsx \
  --db data/lab.db \
  --credentials out/fuzzing-lab-credentials.xlsx \
  --json out/roster-report.json

# Docker deployment (recommended)
python3 deploy.py up                                        # first run: accounts + sheet
python3 deploy.py students students.xlsx --public-keys keys.xlsx
python3 deploy.py credentials --keys keys.xlsx              # rewrite the sheet only
python3 deploy.py credentials --rotate                      # new passwords for everybody
```

The sheet is written to `data/docker/credentials.xlsx` by default (mode 0600):

| Column | Meaning |
|---|---|
| `username` | the account (unchanged) |
| `encrypted_password` | the password encrypted with that student's public key (base64, RSAES-OAEP-SHA256) |
| `password` | plaintext **only** for students without a usable key, so the class is never locked out (`--no-plaintext-for-keyless` disables that fallback) |
| `encryption` | the scheme (`RSA-OAEP-SHA256`) |
| `key_fingerprint` | the key fingerprint, identical to `ssh-keygen -lf id_rsa_lab.pub`, so a student can check their own row |
| `note` | e.g. "password unchanged by this run" |

Details that matter:

* the database stores **only scrypt hashes**; the readable password exists in
  this sheet and nowhere else;
* the sheet only contains passwords this run actually wrote to the database —
  an account whose password was not rotated gets no (wrong) secret and a note
  instead;
* a student only needs their own row, so leaking the sheet only exposes other
  students' encrypted rows.

## 3. Student: decrypt your own password

```bash
python3 tools/decrypt_password.py \
  --key ~/.ssh/id_rsa_lab \
  --sheet passwords.csv \
  --user u3622490
# => u3622490: <your password>
```

`passwords.csv` is the class sheet shipped in the student handout; the tutor's
own copy of the same sheet is called `fuzzing-lab-credentials.xlsx` (`.xlsx` or
`.csv` both work).

Without `--user` it prints every row it can open (only yours will succeed).

## 4. Fallback when a password is lost

```bash
python3 deploy.py passwd u3622490                 # random, must change at sign-in
python3 deploy.py passwd u3622490 New-Pass-2026!  # explicit
```

## 5. Encryption details (for students who want to audit it)

* scheme: `RSAES-OAEP` with `SHA-256` (RFC 8017 §7.1), MGF1-SHA256, empty label;
* only the password itself is encrypted (≤ 190 bytes for a 2048-bit key), so no
  symmetric layer is needed;
* pure standard library in `tools/student_crypto.py` (`hashlib` + `secrets` +
  `pow`), interoperable with
  `openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256`;
* OpenSSH one-line (`ssh-rsa`) and PEM (SPKI / PKCS#1) public keys are
  accepted; private keys must be PEM PKCS#1 or PKCS#8 (an
  `ENCRYPTED PRIVATE KEY` is refused with instructions);
* RSA keys below 2048 bits are refused (the tool suggests
  `ssh-keygen -t rsa -b 3072`).

One-line self test:

```bash
python3 tools/student_crypto.py encrypt --key "$(cat ~/.ssh/id_rsa_lab.pub)" --password test
python3 tools/student_crypto.py fingerprint --key "$(cat ~/.ssh/id_rsa_lab.pub)"
ssh-keygen -lf ~/.ssh/id_rsa_lab.pub   # the two fingerprints must match
```
