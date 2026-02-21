import random
import string
import math


# ------------------------------
# Custom Linked List (User Defined Data Structure)
# ------------------------------

class Node:
    def __init__(self, data):
        self.data = data
        self.next = None


class CustomLinkedList:
    def __init__(self):
        self.head = None

    def append(self, data):
        new_node = Node(data)
        if not self.head:
            self.head = new_node
            return
        temp = self.head
        while temp.next:
            temp = temp.next
        temp.next = new_node

    def search(self, key):
        temp = self.head
        while temp:
            if temp.data == key:
                return True
            temp = temp.next
        return False

    def display(self):
        if not self.head:
            print("No passwords generated yet.")
            return

        temp = self.head
        while temp:
            print(temp.data)
            temp = temp.next


# ------------------------------
# Password Generator Class
# ------------------------------

class PasswordGenerator:
    def generate(self, length, use_upper=True, use_lower=True,
                 use_digits=True, use_symbols=True):

        if length <= 0:
            raise ValueError("Password length must be greater than 0.")

        char_pool = ""

        if use_upper:
            char_pool += string.ascii_uppercase
        if use_lower:
            char_pool += string.ascii_lowercase
        if use_digits:
            char_pool += string.digits
        if use_symbols:
            char_pool += string.punctuation

        if not char_pool:
            raise ValueError("No character types selected.")

        password = ''.join(random.choice(char_pool) for _ in range(length))
        return password


# ------------------------------
# Entropy Calculator
# ------------------------------

class EntropyCalculator:
    def calculate(self, password):

        if not password:
            return 0

        pool_size = 0

        if any(c.islower() for c in password):
            pool_size += 26
        if any(c.isupper() for c in password):
            pool_size += 26
        if any(c.isdigit() for c in password):
            pool_size += 10
        if any(c in string.punctuation for c in password):
            pool_size += len(string.punctuation)

        if pool_size == 0:
            return 0

        entropy = len(password) * math.log2(pool_size)
        return round(entropy, 2)


# ------------------------------
# Strength Analyzer
# ------------------------------

class PasswordStrengthAnalyzer:
    def analyze(self, password):

        if not password:
            return "Invalid"

        score = 0

        if len(password) >= 8:
            score += 1
        if any(c.islower() for c in password):
            score += 1
        if any(c.isupper() for c in password):
            score += 1
        if any(c.isdigit() for c in password):
            score += 1
        if any(c in string.punctuation for c in password):
            score += 1

        if score <= 2:
            return "Weak"
        elif score <= 4:
            return "Medium"
        else:
            return "Strong"


# ------------------------------
# Dictionary Attack Simulator
# ------------------------------

class DictionaryAttackSimulator:
    def __init__(self):
        self.wordlist = CustomLinkedList()
        weak_passwords = ["password", "123456", "admin",
                          "qwerty", "letmein", "welcome"]

        for word in weak_passwords:
            self.wordlist.append(word)

    def check(self, password):
        return self.wordlist.search(password)


# ------------------------------
# Main Interface (CLI)
# ------------------------------

def main():

    generator = PasswordGenerator()
    analyzer = PasswordStrengthAnalyzer()
    entropy_calc = EntropyCalculator()
    attack_sim = DictionaryAttackSimulator()
    history = CustomLinkedList()

    while True:
        print("\n==== Secure Password Tool ====")
        print("1. Generate Password")
        print("2. Check Password Strength")
        print("3. Simulate Dictionary Attack")
        print("4. View Generated Password History")
        print("5. Exit")

        choice = input("Enter choice: ").strip()

        if choice == "1":
            try:
                length_input = input("Enter password length: ").strip()
                if not length_input.isdigit():
                    print("Please enter a valid number.")
                    continue

                length = int(length_input)

                password = generator.generate(length)
                history.append(password)

                print("Generated Password:", password)

            except Exception as e:
                print("Error:", e)

        elif choice == "2":
            password = input("Enter password to analyze: ").strip()

            strength = analyzer.analyze(password)
            entropy = entropy_calc.calculate(password)

            print("Strength:", strength)
            print("Entropy:", entropy, "bits")

        elif choice == "3":
            password = input("Enter password to test: ").strip()

            if attack_sim.check(password):
                print("Password found in weak dictionary! Vulnerable.")
            else:
                print("Password NOT found in dictionary.")

        elif choice == "4":
            print("\nGenerated Password History:")
            history.display()

        elif choice == "5":
            print("Exiting program.")
            break

        else:
            print("Invalid choice. Please select 1-5.")


if __name__ == "__main__":
    main()
