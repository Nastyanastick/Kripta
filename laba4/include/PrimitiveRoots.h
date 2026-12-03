#pragma once

#include <vector>
#include "../../laba2/include/laba2.h"


bool hasPrimitiveRoots(const BigInteger& n);
std::vector<BigInteger> getPrimeFactors(BigInteger n);
bool isPrimitiveRoot(const BigInteger& g, const BigInteger& n, const BigInteger& m, const std::vector<BigInteger>& primeFactors);
std::vector<BigInteger> findPrimitiveRoots(const BigInteger& n);