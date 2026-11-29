/* ARM EABI helper required by the unchanged upstream calltrace source when
 * built with freestanding GCC. Returns quotient in r0 and remainder in r1. */
unsigned long long __aeabi_uidivmod(unsigned numerator, unsigned denominator) {
    unsigned long long remainder = 0;
    unsigned quotient = 0;
    if (!denominator) return 0;
    for (int bit = 31; bit >= 0; --bit) {
        remainder = (remainder << 1) | ((numerator >> bit) & 1U);
        if (remainder >= denominator) {
            remainder -= denominator;
            quotient |= 1U << bit;
        }
    }
    return (remainder << 32) | quotient;
}
