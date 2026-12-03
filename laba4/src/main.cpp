#include <iostream>
#include <vector>
#include <algorithm>
#include <string>
#include <iomanip>
#include "../include/PrimitiveRoots.h"
#include "../include/DiffieHellman.h"

int passed = 0;
int failed = 0;

void check(const std::string& testName, bool condition) {
    if (condition) {
        passed++;
    } else {
        failed++;
        std::cout << "[ERROR] " << testName << '\n';
    }
}

void testPrimitiveRootsExamples() {
    struct TestCase {
        BigInteger n;
        std::vector<BigInteger> expected;
    };

    std::vector<TestCase> tests = {
        {2, {1}},
        {3, {2}},
        {4, {3}},
        {5, {2, 3}},
        {7, {3, 5}},
        {8, {}},
        {9, {2, 5}},
        {10, {3, 7}},
        {12, {}},
        {14, {3, 5}},
        {15, {}}
    };

    for (const TestCase& test : tests) {
        std::vector<BigInteger> actual = findPrimitiveRoots(test.n);

        std::sort(actual.begin(), actual.end());
        std::vector<BigInteger> expected = test.expected;
        std::sort(expected.begin(), expected.end());

        check("n = " + test.n.convert_to<std::string>(), actual == expected);
    }
}

void testInvalidN() {
    std::vector<BigInteger> invalidValues = {0, 1, -5};

    for (const BigInteger& n : invalidValues) {
        bool exceptionThrown = false;

        try {
            findPrimitiveRoots(n);
        } catch (...) {
            exceptionThrown = true;
        }

        check("Invalid n = " + n.convert_to<std::string>(), exceptionThrown);
    }
}

void demonstrateSelectedValues() {
    std::vector<int> values = {101, 257, 512, 1009, 2048, 2187, 3125, 5002, 10007, 100000};

    std::cout << "\n=== Selected examples ===\n";

    for (int n : values) {
        std::vector<BigInteger> roots = findPrimitiveRoots(n);

        std::cout << "n = " << n << ": ";

        if (roots.empty()) {
            std::cout << "no primitive roots";
        } else {
            for (const BigInteger& root : roots) {
                std::cout << root << " ";
            }
        }

        std::cout << '\n';
    }
}
int main(int argc, char* argv[]) {
    std::cout << "=== Primitive roots tests ===\n";
    testPrimitiveRootsExamples();
    testInvalidN();

    std::cout << "Passed: " << passed << '\n';
    std::cout << "Failed: " << failed << '\n';

    if (failed > 0) return 1;

    std::vector<uint8_t> testData = { 0x61, 0x62, 0x63 };
    std::vector<uint8_t> hash = SHA256(testData);
    std::cout << "SHA-256 test (abc): ";
    for (uint8_t byte : hash) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(byte);
    }
    std::cout << std::dec << '\n';

    if (argc == 1) {
        std::cout << "Run Alice and Bob in separate terminals.\n";
    } else if (std::string(argv[1]) == "alice") {
        DiffieHellman::runAlice();
    } else if (std::string(argv[1]) == "bob") {
        DiffieHellman::runBob();
    } else {
        std::cout << "Unknown mode\n";
        return 1;
    }

    return 0;
}