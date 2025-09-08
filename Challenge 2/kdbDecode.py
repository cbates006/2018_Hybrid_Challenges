import lfsr2

def Decode(filePath: str):
    print("Path to decode: ", filePath)

    print("Decoding...")

    try:
        with open(filePath, 'r') as file:
            print("opening...")
            content = file.read()
            print("reading...")
            print(content)

            byte_string = content.encode("utf-8")
            encrypted = lfsr2.Crypt(byte_string, 0x4F574154)
            print("encoded")
            print(encrypted)
            decoded = lfsr2.Crypt(encrypted, 0x4F574154)
            print(decoded.decode("utf-8"))

    except FileNotFoundError:
        print(f"Error: The file '{filePath}' was not found in the current working directory or its subdirectories.")
    except Exception as e:
        print(f"An error occurred: {e}")


import struct
import sys

# Initial LFSR value
LFSR_INIT = 0x4F574154

def read_null_terminated_string(data):
    if isinstance(data, int):  # Convert single int to bytes
        data = bytes([data])
    return data.split(b'\x00', 1)[0].decode(errors='replace')


def lfsr_decrypt(data, seed=LFSR_INIT):
    result = bytearray()
    lfsr = seed
    for byte in data:
        result.append(byte ^ (lfsr & 0xFF))
        lsb = lfsr & 1
        lfsr >>= 1
        if lsb:
            lfsr ^= 0x80200003  # Example tap, adjust if spec from Challenge 1 differs
    return bytes(result)

def parse_kdb_file(filepath):
    with open(filepath, 'rb') as f:
        file_data = f.read()

    def read(offset, fmt):
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, file_data[offset:offset+size])

    def read_bytes(offset, size):
        return file_data[offset:offset+size]

    # --- HEADER ---
    magic = file_data[:6]
    if magic != b'CT2018':
        print("Invalid magic header.")
        return

    entry_list_ptr = struct.unpack_from('<I', file_data, 6)[0]

    # --- ENTRY LIST ---
    entries = []
    for i in range(127):
        entry_offset = entry_list_ptr + i * 20  # 16 for name + 4 for pointer

        # Prevent reading past file
        if entry_offset + 20 > len(file_data):
            break  # Entry structure incomplete

        raw_name = file_data[entry_offset:entry_offset + 16]
        if len(raw_name) < 1:
            continue  # Skip empty/incomplete entry

        name = read_null_terminated_string(raw_name)
        block_ptr = struct.unpack_from('<I', file_data, entry_offset + 16)[0]

        if block_ptr == 0xFFFFFFFF:
            break

        # --- BLOCK LIST ---
        blocks = []
        for j in range(255):
            block_offset = block_ptr + j * 6  # 2 bytes size + 4 bytes ptr

            # Check bounds before reading
            if block_offset + 6 > len(file_data):
                break

            size, data_ptr = struct.unpack_from('<HI', file_data, block_offset)

            if data_ptr == 0xFFFFFFFF:
                break

            # Validate data pointer and size
            if data_ptr + size > len(file_data):
                #print(f"Skipping block due to invalid size or pointer at entry '{name}'")
                continue

            block_data = read_bytes(data_ptr, size)
            blocks.append(block_data)

    # Output results
    for name, decoded_data in entries:
        print(f"{name}: {decoded_data}")

    print("done")

if __name__ == "__main__":
    # Get input from command line
    path = input("Enter the file path to the file you would like to decode: ")
    parsed = parse_kdb_file(path)
    print(lfsr_decrypt(parsed))
    #Decode(path)