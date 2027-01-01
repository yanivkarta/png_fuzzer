''' Checksum Fixer '''
''' ================ '''
''' This script is used to fix the checksum of a PNG file. It reads the PNG file, calculates the correct CRC32 checksum for each chunk, and updates the chunk's CRC field accordingly'''
''' It reads the PNG file in binary mode, processes each chunk, and writes the modified data back to the file. The script also handles errors and provides informative messages to the user.''' 


import struct
import zlib
import sys
import os



#    SyntaxError: Non-UTF-8 code starting with '\x89' in file /home/kardon/png_fuzzer/samples_backup/skia/android_test_skia_pwned_png_consumer_double_free_1797389800_0.png.firefox.double_free.retry0_skia_pwned_png_consumer_double_free_1797389800_0.png on line 1, but no encoding declared; see https://peps.python.org/pep-0263/ for details
# -*- coding: utf-8 -*-
# android_test_skia_pwned_png_consumer_double_free_1797389800_0.png.firefox.double_free.retry0_skia_pwned_png_consumer_double_free_1797389800_0.png  
# Fixing CRC for chunk zTXt at offset 2832334.
# An error occurred while fixing checksum for android_test_skia_pwned_png_consumer_double_free_1797389800_0.png.firefox.double_free.retry0_skia_pwned_png_consumer_double_free_1797389800_0.png: unpack requires a buffer of 4 bytes

def fix_png_checksum(file_path):
    try:
        with open(file_path, 'r+b') as f:
            # Read the PNG signature (8 bytes)
            signature = f.read(8)
            if signature != b'\x89PNG\r\n\x1a\n':
                print(f"Error: {file_path} is not a valid PNG file.")
                return

            while True:
                # Read the length of the chunk (4 bytes)
                length_bytes = f.read(4)
                if len(length_bytes) < 4:
                    break  # End of file reached

                length = struct.unpack('>I', length_bytes)[0]

                # Read the chunk type (4 bytes)
                chunk_type = f.read(4)

                # Read the chunk data
                chunk_data = f.read(length)

                # Read the CRC (4 bytes)
                crc_bytes = f.read(4)

                # Calculate the correct CRC for the chunk
                calculated_crc = zlib.crc32(chunk_type + chunk_data) & 0xffffffff

                # Update the CRC in the file if it doesn't match
                #An error occurred while fixing checksum for android_test_skia_pwned_png_consumer_double_free_1797389800_0.png.firefox.double_free.retry0_skia_pwned_png_consumer_double_free_1797389800_0.png: unpack requires a buffer of 4 bytes
                #ignore unexpected end of file while reading CRC for chunk zTXt at offset 2832334. or other header errors
                if len(crc_bytes) < 4:
                    print(f"Warning: Unexpected end of file while reading CRC for chunk {chunk_type.decode('ascii')} at offset {f.tell() - 4}. Skipping CRC update.")
                    continue
                write_crc = struct.unpack('>I', crc_bytes)[0]

                if write_crc != calculated_crc:
                    print(f"Fixing CRC for chunk {chunk_type.decode('ascii')} at offset {f.tell() - 4}.")
                    # Move the file pointer back to the CRC position
                    f.seek(-4, os.SEEK_CUR)
                    # Write the correct CRC
                    f.write(struct.pack('>I', calculated_crc))
                

    except Exception as e:
        print(f"An error occurred while fixing checksum for {file_path}: {e}")

                
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python checksum_fixer.py <png_folder> or <png_file>")
        sys.exit(1)

    png_file = sys.argv[1]

    if os.path.isdir(png_file):
        for root, dirs, files in os.walk(png_file):
            for file in files:
                if file.lower().endswith('.png'):
                    full_path = os.path.join(root, file)
                    print(f"Processing {full_path}...")
                    fix_png_checksum(full_path)
    elif not os.path.isfile(png_file):
        print(f"Error: {png_file} does not exist.")
        sys.exit(1)
    else:
        fix_png_checksum(png_file)


