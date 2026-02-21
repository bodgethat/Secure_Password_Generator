import unittest
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from secure_password_tool import (
    PasswordGenerator,
    EntropyCalculator,
    PasswordStrengthAnalyzer,
    DictionaryAttackSimulator,
    CustomLinkedList
)


class TestPasswordGenerator(unittest.TestCase):

    def test_password_length_12(self):
        gen = PasswordGenerator()
        password = gen.generate(12)
        self.assertEqual(len(password), 12)

    def test_password_length_6(self):
        gen = PasswordGenerator()
        password = gen.generate(6)
        self.assertEqual(len(password), 6)

    def test_password_not_empty(self):
        gen = PasswordGenerator()
        password = gen.generate(10)
        self.assertGreater(len(password), 0)

    def test_invalid_length_raises_error(self):
        gen = PasswordGenerator()
        with self.assertRaises(ValueError):
            gen.generate(0)


class TestEntropyCalculator(unittest.TestCase):

    def test_high_entropy_complex_password(self):
        calc = EntropyCalculator()
        entropy = calc.calculate("Ab#93xP!")
        self.assertGreater(entropy, 40)

    def test_low_entropy_simple_password(self):
        calc = EntropyCalculator()
        entropy = calc.calculate("aaaa")
        self.assertLess(entropy, 30)

    def test_empty_password_returns_zero(self):
        calc = EntropyCalculator()
        entropy = calc.calculate("")
        self.assertEqual(entropy, 0)

    def test_entropy_returns_float(self):
        calc = EntropyCalculator()
        entropy = calc.calculate("Hello123!")
        self.assertIsInstance(entropy, float)


class TestPasswordStrengthAnalyzer(unittest.TestCase):

    def test_weak_password(self):
        analyzer = PasswordStrengthAnalyzer()
        result = analyzer.analyze("abc")
        self.assertEqual(result, "Weak")

    def test_strong_password(self):
        analyzer = PasswordStrengthAnalyzer()
        result = analyzer.analyze("Ab#93xP!kL2@")
        self.assertEqual(result, "Strong")

    def test_medium_password(self):
        analyzer = PasswordStrengthAnalyzer()
        result = analyzer.analyze("Hello123")
        self.assertEqual(result, "Medium")

    def test_empty_password_invalid(self):
        analyzer = PasswordStrengthAnalyzer()
        result = analyzer.analyze("")
        self.assertEqual(result, "Invalid")


class TestDictionaryAttackSimulator(unittest.TestCase):

    def test_detects_password(self):
        sim = DictionaryAttackSimulator()
        self.assertTrue(sim.check("password"))

    def test_detects_123456(self):
        sim = DictionaryAttackSimulator()
        self.assertTrue(sim.check("123456"))

    def test_detects_admin(self):
        sim = DictionaryAttackSimulator()
        self.assertTrue(sim.check("admin"))

    def test_safe_password_not_detected(self):
        sim = DictionaryAttackSimulator()
        self.assertFalse(sim.check("X!k9@mLp#2"))


class TestCustomLinkedList(unittest.TestCase):

    def test_append_creates_head(self):
        ll = CustomLinkedList()
        ll.append("testpass1")
        self.assertIsNotNone(ll.head)

    def test_head_data_correct(self):
        ll = CustomLinkedList()
        ll.append("mypassword")
        self.assertEqual(ll.head.data, "mypassword")

    def test_multiple_entries_order(self):
        ll = CustomLinkedList()
        ll.append("pass1")
        ll.append("pass2")
        self.assertEqual(ll.head.data, "pass1")
        self.assertEqual(ll.head.next.data, "pass2")

    def test_search_existing_value(self):
        ll = CustomLinkedList()
        ll.append("hello")
        self.assertTrue(ll.search("hello"))

    def test_search_missing_value(self):
        ll = CustomLinkedList()
        ll.append("hello")
        self.assertFalse(ll.search("world"))


if __name__ == "__main__":
    unittest.main()