/* Shared library loaded by loadlib. The exports take integer arguments. */
long oliver_add(long a, long b)
{
    return a + b;
}

long oliver_answer(void)
{
    return 42;
}

long oliver_sum7(long a, long b, long c, long d, long e, long f, long g)
{
    return a + b + c + d + e + f + g;
}
