import sys
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def load_private_key(private_key_path):
    """Load RSA private key from PEM file"""
    try:
        with open(private_key_path, 'rb') as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )
        return private_key
    except Exception as e:
        print(f"Error loading private key: {e}")
        sys.exit(1)


def parse_envelope(envelope_path):
    """Parse the digital envelope according to the specified format"""
    try:
        with open(envelope_path, 'rb') as f:
            # Read 2-byte length of RSA-encrypted AES key
            key_length_bytes = f.read(2)
            if len(key_length_bytes) != 2:
                raise ValueError("Could not read key length")
            
            key_length = struct.unpack('>H', key_length_bytes)[0]  # Big-endian unsigned short
            print(f"RSA-encrypted AES key length: {key_length} bytes")
            
            # Read RSA-encrypted AES key
            encrypted_aes_key = f.read(key_length)
            if len(encrypted_aes_key) != key_length:
                raise ValueError("Could not read encrypted AES key")
            
            # Read 8-byte AES nonce
            nonce = f.read(8)
            if len(nonce) != 8:
                raise ValueError("Could not read AES nonce")
            
            # Read remaining data as AES ciphertext
            ciphertext = f.read()
            if not ciphertext:
                raise ValueError("No ciphertext found")
            
            print(f"Nonce: {nonce.hex()}")
            print(f"Ciphertext length: {len(ciphertext)} bytes")
            
            return encrypted_aes_key, nonce, ciphertext
            
    except Exception as e:
        print(f"Error parsing envelope: {e}")
        sys.exit(1)


def decrypt_aes_key(encrypted_aes_key, private_key):
    """Decrypt the AES key using RSA private key with OAEP padding"""
    try:
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA1()),
                algorithm=hashes.SHA1(),
                label=None
            )
        )
        print(f"Decrypted AES key length: {len(aes_key)} bytes")
        return aes_key
    except Exception as e:
        print(f"Error decrypting AES key: {e}")
        sys.exit(1)


def decrypt_aes_ctr(ciphertext, aes_key, nonce):
    """Decrypt the ciphertext using AES-256 in CTR mode"""
    try:
        # For CTR mode, we need a 16-byte counter block
        # The 8-byte nonce is typically padded with zeros or a counter
        counter = nonce + b'\x00' * 8  # Pad nonce to 16 bytes
        
        cipher = Cipher(
            algorithms.AES(aes_key),
            modes.CTR(counter),
            backend=default_backend()
        )
        
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        print(f"Decrypted plaintext length: {len(plaintext)} bytes")
        return plaintext
        
    except Exception as e:
        print(f"Error decrypting with AES-CTR: {e}")
        sys.exit(1)


def detect_file_type(data):
    """Detect file type based on magic numbers/headers"""
    if not data:
        return "unknown", ""
    
    # Common file signatures
    signatures = {
        b'\x89PNG\r\n\x1a\n': ('PNG image', '.png'),
        b'\xff\xd8\xff': ('JPEG image', '.jpg'),
        b'GIF87a': ('GIF image (87a)', '.gif'),
        b'GIF89a': ('GIF image (89a)', '.gif'),
        b'%PDF': ('PDF document', '.pdf'),
        b'PK\x03\x04': ('ZIP archive', '.zip'),
        b'PK\x05\x06': ('ZIP archive (empty)', '.zip'),
        b'PK\x07\x08': ('ZIP archive (spanned)', '.zip'),
        b'\x50\x4b\x03\x04': ('ZIP archive', '.zip'),
        b'Rar!\x1a\x07\x00': ('RAR archive', '.rar'),
        b'7z\xbc\xaf\x27\x1c': ('7-Zip archive', '.7z'),
        b'\x1f\x8b\x08': ('Gzip compressed', '.gz'),
        b'BM': ('Windows Bitmap', '.bmp'),
        b'RIFF': ('RIFF container (WAV/AVI)', '.wav'),
        b'\x00\x00\x01\x00': ('Windows Icon', '.ico'),
        b'\x4d\x5a': ('Windows Executable', '.exe'),
        b'\x7f\x45\x4c\x46': ('Linux Executable (ELF)', ''),
        b'\xca\xfe\xba\xbe': ('Java Class File', '.class'),
        b'\xfe\xed\xfa\xce': ('Mach-O binary (32-bit)', ''),
        b'\xfe\xed\xfa\xcf': ('Mach-O binary (64-bit)', ''),
        b'\xcf\xfa\xed\xfe': ('Mach-O binary (reverse 32-bit)', ''),
        b'\xcf\xfa\xed\xfe': ('Mach-O binary (reverse 64-bit)', ''),
    }
    
    # Check for exact matches first
    for signature, (file_type, extension) in signatures.items():
        if data.startswith(signature):
            return file_type, extension
    
    # Check for partial matches
    if data.startswith(b'RIFF') and b'WAVE' in data[:12]:
        return 'WAV audio', '.wav'
    elif data.startswith(b'RIFF') and b'AVI ' in data[:12]:
        return 'AVI video', '.avi'
    elif data.startswith(b'RIFF') and b'WEBP' in data[:12]:
        return 'WebP image', '.webp'
    
    # Check if it looks like text
    try:
        text_sample = data[:1000].decode('utf-8')
        if all(ord(c) < 128 and (c.isprintable() or c.isspace()) for c in text_sample):
            return 'Text file', '.txt'
    except UnicodeDecodeError:
        pass
    
    return 'Unknown binary file', '.bin'


def main():
    envelope_path = "envelope.bin"
    private_key_path = "private.pem"
    output_path = "output"
    
    print("=== Digital Envelope Decryption ===")
    print(f"Envelope file: {envelope_path}")
    print(f"Private key: {private_key_path}")
    print(f"Output file: {output_path}")
    print()
    
    # Step 1: Load private key
    print("1. Loading RSA private key...")
    private_key = load_private_key(private_key_path)
    
    # Step 2: Parse envelope
    print("2. Parsing envelope...")
    encrypted_aes_key, nonce, ciphertext = parse_envelope(envelope_path)
    
    # Step 3: Decrypt AES key
    print("3. Decrypting AES key with RSA...")
    aes_key = decrypt_aes_key(encrypted_aes_key, private_key)
    
    # Step 4: Decrypt ciphertext
    print("4. Decrypting ciphertext with AES-CTR...")
    plaintext = decrypt_aes_ctr(ciphertext, aes_key, nonce)
    
    # Step 5: Detect file type
    print("5. Detecting file type...")
    file_type, suggested_ext = detect_file_type(plaintext)
    print(f"Detected file type: {file_type}")
    if suggested_ext:
        print(f"Suggested extension: {suggested_ext}")
        output_path += suggested_ext
    
    # Step 6: Save decrypted file
    print("6. Saving decrypted file...")
    with open(output_path, 'wb') as f:
        f.write(plaintext)
    
    print(f"\nDecryption complete! File saved as: {output_path}")
    print(f"File size: {len(plaintext)} bytes")
    
    # Show hex preview of first few bytes
    preview_length = min(32, len(plaintext))
    hex_preview = plaintext[:preview_length].hex()
    print(f"Hex preview (first {preview_length} bytes): {hex_preview}")


if __name__ == "__main__":
    main()