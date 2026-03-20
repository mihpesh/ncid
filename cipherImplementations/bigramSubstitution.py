import numpy as np
from cipherImplementations.cipher import Cipher

class BigramSubstitution(Cipher):
    def __init__(self, alphabet, unknown_symbol, unknown_symbol_number):
        self.alphabet = alphabet
        self.unknown_symbol = unknown_symbol
        self.unknown_symbol_number = unknown_symbol_number
        

    # a property to adhere to the base class structure
    @property
    def needs_plaintext_of_specific_length(self):
        return False

    def generate_random_key(self, length=None):
        # The key is a permutation of all 676 possible bigrams.
        # Mapping: Input Bigram Index -> Output Bigram Index
        key = np.arange(676)
        np.random.shuffle(key)
        return key

    def encrypt(self, plaintext, key):
        
        alphabet_size = len(self.alphabet)
        
        # 1. Padding for even number of symbols
        # If odd, we append the first symbol of the alphabet (usually index 0)
        working_text = list(plaintext)
        if len(working_text) % 2 != 0:
            working_text.append(0) 

        ciphertext = []
        # 2. Process the text in steps of 2 (bigrams)
        for i in range(0, len(working_text), 2):
            char1 = working_text[i]
            char2 = working_text[i+1]
            
            # Convert bigram to a single index (base alphabet_size)
            bigram_index = char1 * alphabet_size + char2
            
            # Perform substitution using the key mapping
            try:
                encrypted_bigram_index = key[bigram_index]
            except IndexError:
                # Fallback if indices are out of bounds
                encrypted_bigram_index = bigram_index
            
            # Convert back from a single index to two characters
            c1 = encrypted_bigram_index // alphabet_size
            c2 = encrypted_bigram_index % alphabet_size
            
            ciphertext.append(c1)
            ciphertext.append(c2)
            
        return ciphertext

    def decrypt(self, ciphertext, key): 

        plaintext = []
        #ss 
        # Create inverse key (Lookup: Which original bigram mapped to X?)
        # key[original] = encrypted  =>  inv_key[encrypted] = original
        inv_key = np.zeros(676, dtype=int)
        inv_key[key] = np.arange(676)

        # Decryption in steps of 2
        for i in range(0, len(ciphertext), 2):
            # check for odd lengths 
            if i + 1 >= len(ciphertext):
                break

            char1 = ciphertext[i]
            char2 = ciphertext[i+1]

            # Pass through unknown characters
            if char1 == self.unknown_symbol_number or char2 == self.unknown_symbol_number:
                plaintext.extend([self.unknown_symbol_number, self.unknown_symbol_number])
                continue

            
            bigram_index = char1 * 26 + char2
            
            # Inverse substitution
            orig_bigram_index = inv_key[bigram_index]
            
            # Convert back to two characters
            orig_char1 = orig_bigram_index // 26
            orig_char2 = orig_bigram_index % 26
            
            plaintext.extend([orig_char1, orig_char2])
            
        return np.array(plaintext)

    def filter(self, plaintext, keep_unknown_symbols):
         if not keep_unknown_symbols:
            if isinstance(plaintext, bytes):
                # Tensorflow: text as bytes
                plaintext = plaintext.lower()
                all_bytes = bytes(range(256))
                delete_bytes = b''.join([bytes([b]) for b in all_bytes if bytes([b]) not in self.alphabet])
                return plaintext.translate(None, delete_bytes)
            else:
                # Fallback: text as string
                alphabet_str = self.alphabet.decode('utf-8') if isinstance(self.alphabet, bytes) else self.alphabet
                return plaintext.lower().translate(str.maketrans('', '', ''.join(c for c in map(chr, range(256)) if c not in alphabet_str)))
         return plaintext
    
