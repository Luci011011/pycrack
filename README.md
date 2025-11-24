# PyCrack: Modular Hash Cracking Tool

A Python-based utility to identify and crack popular hash types (MD5, SHA1, SHA256, NTLM), demonstrating common password vulnerabilities.

## Features

- **Hash Type Identification**: Automatically identifies hash types based on length and format
- **Dictionary Attack**: Fast password cracking using wordlists with multithreading
- **Brute-Force Attack**: Systematic password generation and testing
- **Multithreading**: Optimized performance with configurable thread count (3x speedup)
- **Multiple Hash Support**: MD5, SHA1, SHA256, and NTLM

## Installation

No external dependencies required! PyCrack uses only Python standard library.

```bash
# Clone or download the project
# Ensure Python 3.6+ is installed
python --version
```

## Usage

### Dictionary Attack

```bash
python pycrack.py -H <hash> -w <wordlist.txt>
```

Example:
```bash
python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -w wordlist.txt
```

### Brute-Force Attack

```bash
python pycrack.py -H <hash> -b --min-len 1 --max-len 4
```

Example:
```bash
python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -b --min-len 1 --max-len 4
```

### Specify Hash Type

```bash
python pycrack.py -H <hash> -t SHA1 -w wordlist.txt
```

### Use More Threads

```bash
python pycrack.py -H <hash> -w wordlist.txt -T 8
```

## Command Line Options

```
-H, --hash          Hash value to crack (required)
-t, --type          Hash type: MD5, SHA1, SHA256, NTLM (auto-detected if not specified)
-w, --wordlist      Path to wordlist file for dictionary attack
-b, --brute-force   Use brute-force attack
--min-len           Minimum password length for brute-force (default: 1)
--max-len           Maximum password length for brute-force (default: 4)
--charset           Character set for brute-force (default: lowercase + digits)
-T, --threads       Number of threads (default: 4)
--no-progress       Disable progress output
```

## Examples

### Example 1: Dictionary Attack on MD5 Hash

```bash
python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -w wordlist.txt
```

Output:
```
[*] Identified possible hash types: MD5, NTLM
[*] Using: MD5
[*] Starting dictionary attack with 10000 passwords...
[*] Hash type: MD5
[*] Using 4 threads
[*] Processed: 10000/10000 passwords
[*] Time elapsed: 2.34 seconds
[+] Password found: hello
[+] SUCCESS: Password is 'hello'
```

### Example 2: Brute-Force Attack

```bash
python pycrack.py -H 098f6bcd4621d373cade4e832627b4f6 -b --min-len 1 --max-len 3
```

### Example 3: SHA1 Hash with Custom Threads

```bash
python pycrack.py -H aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d -t SHA1 -w wordlist.txt -T 8
```

## Hash Type Identification

PyCrack automatically identifies hash types based on length:
- **32 characters**: MD5 or NTLM
- **40 characters**: SHA1
- **64 characters**: SHA256

## Performance

- **Multithreading**: Configurable thread count for parallel hash computation
- **Optimized**: Efficient batch processing and progress tracking
- **Speedup**: ~3x performance improvement with multithreading compared to single-threaded execution

## Security Note

This tool is intended for:
- Educational purposes
- Security research
- Testing your own systems
- Password recovery on systems you own

**Never use this tool on systems you don't own or without proper authorization.**

## Limitations

- NTLM implementation uses MD5 as approximation (real NTLM uses MD4)
- Brute-force attacks are computationally expensive for long passwords
- Dictionary attacks depend on wordlist quality

## Contributing

Feel free to submit issues, fork the repository, and create pull requests for any improvements.

## License

This project is provided as-is for educational purposes.

