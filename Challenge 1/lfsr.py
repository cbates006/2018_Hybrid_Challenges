
def Crypt(data: bytes, initialValue: int) -> bytes:
    F = 0x87654321
    S = initialValue
    output = bytearray()

    for byte in data:
        # Step the LFSR 8 times
        for _ in range(8):
            if S & 1:
                S = (S >> 1) ^ F
            else:
                S = S >> 1

        key_byte = S & 255  # Take the lowest byte of LFSR
        output.append(byte ^ key_byte)

    return bytes(output)

if __name__ == "__main__":
    # Get data input and convert to byte string
    data = input("Enter the data: ")
    data = str(data)
    dataLength = len(data)
    print("Data Length: ", dataLength)
    byte_string = data.encode("utf-8")

    seed = 0x12345678

    # Encrypt the data
    encrypted = Crypt(byte_string, seed)
    print(encrypted)

    # Decrypt the data
    decrypted = Crypt(encrypted, seed)
    print("Decrypted:", decrypted.decode())