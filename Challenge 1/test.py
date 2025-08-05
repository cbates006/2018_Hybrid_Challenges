def Crypt(data: bytes, initialValue: int) -> bytes:
    """
    Encrypts or decrypts data using an LFSR-based keystream.

    Args:
        data (bytes): Input data to encrypt or decrypt.
        initialValue (int): Initial seed value for the LFSR (32-bit).

    Returns:
        bytes: XORed (obfuscated or de-obfuscated) output.
    """
    F = 0x87654321  # Feedback value
    S = initialValue
    output = bytearray()

    for byte in data:
        # Step the LFSR 8 times
        for _ in range(8):
            if S & 1:
                S = (S >> 1) ^ F
            else:
                S >>= 1

        key_byte = S & 0xFF  # Take the lowest byte of LFSR
        output.append(byte ^ key_byte)

    return bytes(output)


if __name__ == "__main__":
    original = b"apple"
    seed = 0xFFFFFFFF

    encrypted = Crypt(original, seed)
    print("Encrypted (hex):", encrypted.hex())

    decrypted = Crypt(encrypted, seed)
    print("Decrypted:", decrypted.decode())

