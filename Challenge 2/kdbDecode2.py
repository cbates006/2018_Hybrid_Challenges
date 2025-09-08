import struct
import sys

# Constants
LFSR_INIT = 0x4F574154
MAGIC = b'CT2018'

def read_null_terminated_string(data):
    if isinstance(data, int):
        data = bytes([data])
    return data.split(b'\x00', 1)[0].decode(errors='replace')

def lfsr_decrypt(data, seed=LFSR_INIT):
    decrypted = bytearray()
    lfsr = seed
    for byte in data:
        decrypted.append(byte ^ (lfsr & 0xFF))
        lsb = lfsr & 1
        lfsr >>= 1
        if lsb:
            lfsr ^= 0x80200003  # ← Adjust this if Challenge 1 used a different tap mask
    return bytes(decrypted)

def parse_kdb_file(filepath):
    with open(filepath, 'rb') as f:
        file_data = f.read()

    if len(file_data) < 10 or file_data[:6] != MAGIC:
        print("Invalid or corrupt KDB file.")
        return

    entry_list_ptr = struct.unpack_from('<I', file_data, 6)[0]

    for i in range(127):
        entry_offset = entry_list_ptr + i * 20  # 16 bytes for name + 4 for ptr

        # Check file bounds
        if entry_offset + 20 > len(file_data):
            break

        raw_name = file_data[entry_offset:entry_offset + 16]
        name = read_null_terminated_string(raw_name)

        block_ptr = struct.unpack_from('<I', file_data, entry_offset + 16)[0]
        if block_ptr == 0xFFFFFFFF:
            break

        # Read blocks for this entry
        blocks = []
        for j in range(255):
            block_offset = block_ptr + j * 6  # 2 bytes size + 4 bytes ptr

            if block_offset + 6 > len(file_data):
                break

            size, data_ptr = struct.unpack_from('<HI', file_data, block_offset)

            if data_ptr == 0xFFFFFFFF or size == 0 or data_ptr + size > len(file_data):
                break

            blocks.append(file_data[data_ptr:data_ptr + size])

        # Combine and decrypt
        combined_data = b''.join(blocks)
        decrypted = lfsr_decrypt(combined_data)

        # Print result
        print(f"{name}: {decrypted.decode(errors='replace')}")

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python kdbDecode.py <path_to_store.kdb>")
        sys.exit(1)

    parse_kdb_file(sys.argv[1])
