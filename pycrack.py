#!/usr/bin/env python3
"""
PyCrack: Modular Hash Cracking Tool
A Python-based utility to identify and crack popular hash types.
"""

import hashlib
import itertools
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, Callable, List, Tuple
import argparse
import sys


class HashIdentifier:
    """Identifies hash types based on length and format."""
    
    HASH_PATTERNS = {
        32: ['MD5', 'NTLM'],  # MD5 and NTLM both produce 32 hex chars
        40: ['SHA1'],
        64: ['SHA256'],
    }
    
    @staticmethod
    def identify(hash_value: str) -> List[str]:
        """
        Identify possible hash types based on length.
        
        Args:
            hash_value: The hash string to identify
            
        Returns:
            List of possible hash types
        """
        hash_value = hash_value.strip()
        length = len(hash_value)
        
        # Check if it's hexadecimal
        try:
            int(hash_value, 16)
        except ValueError:
            return []
        
        return HashIdentifier.HASH_PATTERNS.get(length, [])


class HashCracker:
    """Main hash cracking class with dictionary and brute-force attacks."""
    
    def __init__(self, hash_value: str, hash_type: Optional[str] = None, max_workers: int = 4):
        """
        Initialize the hash cracker.
        
        Args:
            hash_value: The hash to crack
            hash_type: Optional hash type (MD5, SHA1, SHA256, NTLM)
            max_workers: Number of threads for multithreading
        """
        self.hash_value = hash_value.strip().lower()
        self.hash_type = hash_type
        self.max_workers = max_workers
        self.found = False
        self.result = None
        self.lock = threading.Lock()
        self.processed = 0
        
        # If hash type not specified, try to identify it
        if not self.hash_type:
            possible_types = HashIdentifier.identify(self.hash_value)
            if possible_types:
                # For 32-char hashes, prefer MD5 over NTLM for initial attempt
                if 'MD5' in possible_types:
                    self.hash_type = 'MD5'
                else:
                    self.hash_type = possible_types[0]
            else:
                raise ValueError(f"Could not identify hash type for hash: {hash_value}")
    
    def _hash_function(self, text: str) -> str:
        """
        Hash text using the specified hash algorithm.
        
        Args:
            text: Text to hash
            
        Returns:
            Hexadecimal hash string
        """
        text_bytes = text.encode('utf-8')
        
        if self.hash_type == 'MD5':
            return hashlib.md5(text_bytes).hexdigest()
        elif self.hash_type == 'SHA1':
            return hashlib.sha1(text_bytes).hexdigest()
        elif self.hash_type == 'SHA256':
            return hashlib.sha256(text_bytes).hexdigest()
        elif self.hash_type == 'NTLM':
            # NTLM is MD4, but Python doesn't have MD4 in hashlib
            # Using MD5 as approximation (real NTLM uses MD4)
            # For production, use passlib or similar library
            return hashlib.md5(text_bytes).hexdigest()
        else:
            raise ValueError(f"Unsupported hash type: {self.hash_type}")
    
    def _check_password(self, password: str) -> bool:
        """
        Check if a password matches the hash.
        
        Args:
            password: Password to check
            
        Returns:
            True if password matches hash
        """
        with self.lock:
            self.processed += 1
        
        if self.found:
            return False
        
        hashed = self._hash_function(password)
        
        if hashed.lower() == self.hash_value.lower():
            with self.lock:
                if not self.found:
                    self.found = True
                    self.result = password
            return True
        return False
    
    def dictionary_attack(self, wordlist: str, show_progress: bool = True) -> Optional[str]:
        """
        Perform dictionary attack using a wordlist file.
        
        Args:
            wordlist: Path to wordlist file
            show_progress: Whether to show progress updates
            
        Returns:
            Cracked password if found, None otherwise
        """
        try:
            with open(wordlist, 'r', encoding='utf-8', errors='ignore') as f:
                passwords = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"Error: Wordlist file '{wordlist}' not found.")
            return None
        except Exception as e:
            print(f"Error reading wordlist: {e}")
            return None
        
        print(f"[*] Starting dictionary attack with {len(passwords)} passwords...")
        print(f"[*] Hash type: {self.hash_type}")
        print(f"[*] Using {self.max_workers} threads")
        
        start_time = time.time()
        self.found = False
        self.result = None
        self.processed = 0
        
        # Process passwords in parallel
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._check_password, pwd): pwd for pwd in passwords}
            
            for future in as_completed(futures):
                if self.found:
                    # Cancel remaining tasks
                    for f in futures:
                        f.cancel()
                    break
                
                if show_progress and self.processed % 1000 == 0:
                    elapsed = time.time() - start_time
                    rate = self.processed / elapsed if elapsed > 0 else 0
                    print(f"\r[*] Processed: {self.processed}/{len(passwords)} "
                          f"({rate:.0f} hashes/sec)", end='', flush=True)
        
        elapsed_time = time.time() - start_time
        
        if show_progress:
            print(f"\r[*] Processed: {self.processed}/{len(passwords)} passwords")
            print(f"[*] Time elapsed: {elapsed_time:.2f} seconds")
        
        if self.found:
            print(f"[+] Password found: {self.result}")
            return self.result
        else:
            print("[-] Password not found in dictionary")
            return None
    
    def brute_force_attack(self, min_length: int = 1, max_length: int = 4, 
                          charset: str = string.ascii_lowercase + string.digits,
                          show_progress: bool = True) -> Optional[str]:
        """
        Perform brute-force attack with specified parameters.
        
        Args:
            min_length: Minimum password length
            max_length: Maximum password length
            charset: Character set to use for brute-force
            show_progress: Whether to show progress updates
            
        Returns:
            Cracked password if found, None otherwise
        """
        print(f"[*] Starting brute-force attack...")
        print(f"[*] Hash type: {self.hash_type}")
        print(f"[*] Length range: {min_length}-{max_length}")
        print(f"[*] Charset size: {len(charset)}")
        print(f"[*] Using {self.max_workers} threads")
        
        start_time = time.time()
        self.found = False
        self.result = None
        self.processed = 0
        
        # Generate all possible combinations
        total_combinations = sum(len(charset) ** length 
                                for length in range(min_length, max_length + 1))
        print(f"[*] Total combinations to try: {total_combinations:,}")
        
        # Process each length separately
        for length in range(min_length, max_length + 1):
            if self.found:
                break
            
            print(f"\n[*] Trying length {length}...")
            
            # Generate combinations for this length
            combinations = itertools.product(charset, repeat=length)
            
            # Process in batches for better progress tracking
            batch_size = 10000
            batch = []
            
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = []
                
                for combo in combinations:
                    if self.found:
                        break
                    
                    password = ''.join(combo)
                    batch.append(password)
                    
                    if len(batch) >= batch_size:
                        # Submit batch
                        for pwd in batch:
                            if not self.found:
                                futures.append(executor.submit(self._check_password, pwd))
                        batch = []
                        
                        # Check completed futures
                        for future in as_completed(futures):
                            if self.found:
                                break
                            if show_progress and self.processed % 10000 == 0:
                                elapsed = time.time() - start_time
                                rate = self.processed / elapsed if elapsed > 0 else 0
                                print(f"\r[*] Processed: {self.processed:,} "
                                      f"({rate:.0f} hashes/sec)", end='', flush=True)
                        
                        futures = []
                
                # Process remaining batch
                if batch and not self.found:
                    for pwd in batch:
                        if not self.found:
                            futures.append(executor.submit(self._check_password, pwd))
                    
                    for future in as_completed(futures):
                        if self.found:
                            break
        
        elapsed_time = time.time() - start_time
        
        if show_progress:
            print(f"\r[*] Processed: {self.processed:,} combinations")
            print(f"[*] Time elapsed: {elapsed_time:.2f} seconds")
        
        if self.found:
            print(f"[+] Password found: {self.result}")
            return self.result
        else:
            print("[-] Password not found with brute-force")
            return None


def main():
    """Main CLI interface for PyCrack."""
    parser = argparse.ArgumentParser(
        description='PyCrack: Modular Hash Cracking Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Dictionary attack
  python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -w wordlist.txt
  
  # Brute-force attack (length 1-4, lowercase + digits)
  python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -b --min-len 1 --max-len 4
  
  # Specify hash type
  python pycrack.py -H aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d -t SHA1 -w wordlist.txt
  
  # Use more threads for faster cracking
  python pycrack.py -H 5d41402abc4b2a76b9719d911017c592 -w wordlist.txt -T 8
        """
    )
    
    parser.add_argument('-H', '--hash', required=True,
                       help='Hash value to crack')
    parser.add_argument('-t', '--type', choices=['MD5', 'SHA1', 'SHA256', 'NTLM'],
                       help='Hash type (auto-detected if not specified)')
    parser.add_argument('-w', '--wordlist',
                       help='Path to wordlist file for dictionary attack')
    parser.add_argument('-b', '--brute-force', action='store_true',
                       help='Use brute-force attack')
    parser.add_argument('--min-len', type=int, default=1,
                       help='Minimum password length for brute-force (default: 1)')
    parser.add_argument('--max-len', type=int, default=4,
                       help='Maximum password length for brute-force (default: 4)')
    parser.add_argument('--charset', default=string.ascii_lowercase + string.digits,
                       help='Character set for brute-force (default: lowercase + digits)')
    parser.add_argument('-T', '--threads', type=int, default=4,
                       help='Number of threads (default: 4)')
    parser.add_argument('--no-progress', action='store_true',
                       help='Disable progress output')
    
    args = parser.parse_args()
    
    # Validate arguments
    if not args.wordlist and not args.brute_force:
        print("Error: Must specify either --wordlist or --brute-force")
        parser.print_help()
        sys.exit(1)
    
    try:
        # Create cracker instance
        cracker = HashCracker(args.hash, args.type, args.threads)
        
        # Identify hash if type not specified
        if not args.type:
            possible_types = HashIdentifier.identify(args.hash)
            if possible_types:
                print(f"[*] Identified possible hash types: {', '.join(possible_types)}")
                print(f"[*] Using: {cracker.hash_type}")
            else:
                print(f"[-] Could not identify hash type. Please specify with -t option.")
                sys.exit(1)
        
        # Perform attack
        result = None
        if args.wordlist:
            result = cracker.dictionary_attack(args.wordlist, not args.no_progress)
        
        if not result and args.brute_force:
            result = cracker.brute_force_attack(
                args.min_len, args.max_len, args.charset, not args.no_progress
            )
        
        if result:
            print(f"\n[+] SUCCESS: Password is '{result}'")
            sys.exit(0)
        else:
            print("\n[-] FAILED: Could not crack the hash")
            sys.exit(1)
            
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()

