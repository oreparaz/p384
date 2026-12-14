#include <stdio.h>

#include "p384.h"
#include "tests/openssl_fixture.h"

int main(void)
{
    p384_ret_t status = p384_verify(fixture_msg, sizeof fixture_msg,
        fixture_sig, sizeof fixture_sig, fixture_key, sizeof fixture_key);

    puts(status == P384_SUCCESS ? "OK" : "Invalid signature");
    return status == P384_SUCCESS ? 0 : 1;
}
