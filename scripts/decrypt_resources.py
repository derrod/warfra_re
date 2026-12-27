import os
from Crypto.Cipher import AES

res_path = '/path/to/app/Resources'

# key and IV for app version 5.3.9.1 (from libti.cloak.so + AssetCryptImpl)
key = [84, 8, -8, 40, 2, -100, 1, -14, 103, 79, 39, -67, 13, 62, -106, -96]
iv = [124, -81, -26, -50, -11, 111, 15, 69, 66, -125, -67, 3, 24, 61, 115, -41]

# convert key/iv to unsigned int
keyp = [(i if i >= 0 else i + 256) for i in key]
ivp = [(i if i >= 0 else i + 256) for i in iv]
# convert keys to bytes
keyb = b''.join((i).to_bytes(1, 'big') for i in keyp)
ivb = b''.join((i).to_bytes(1, 'big') for i in ivp)

# finally, decrypt all `.bin` files in the resources folder
for path, _, files in os.walk(res_path):
    for _file in files:
        if _file.endswith('.bin'):
            cipher = AES.new(keyb, AES.MODE_CBC, iv=ivb)
            fc = open(os.path.join(path, _file), 'rb').read()
            fd = cipher.decrypt(fc)
            # strip PKCS#7 padding if present
            if fd and 1 <= fd[-1] <= 16 and fd.endswith(bytes([fd[-1]]) * fd[-1]):
                fd = fd[:-fd[-1]]
            open(os.path.join(path, _file[:-4]), 'wb').write(fd)