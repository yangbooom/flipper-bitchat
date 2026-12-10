// host check for app/adv.h: cc -I app tools/adv_test.c -o /tmp/adv_test && /tmp/adv_test
#include <assert.h>
#include <stdio.h>
#include "adv.h"

int main(void) {
    // flags + complete 128-bit list with the mainnet uuid, as iOS sends it
    uint8_t main_ad[21] = {0x02, 0x01, 0x06, 0x11, 0x07};
    memcpy(&main_ad[5], bitchat_uuid_le, 16);
    assert(bitchat_net(main_ad, sizeof(main_ad)) == 1);

    uint8_t test_ad[21];
    memcpy(test_ad, main_ad, sizeof(test_ad));
    test_ad[5] = 0x5A;
    assert(bitchat_net(test_ad, sizeof(test_ad)) == 2);

    // uuid second in a two-uuid incomplete list
    uint8_t two[2 + 32] = {0x21, 0x06};
    memset(&two[2], 0xAB, 16);
    memcpy(&two[18], bitchat_uuid_le, 16);
    assert(bitchat_net(two, sizeof(two)) == 1);

    // other uuid, truncated field, zero-length field: not bitchat, no overread
    uint8_t other[18] = {0x11, 0x07};
    assert(bitchat_net(other, sizeof(other)) == 0);
    assert(bitchat_net(main_ad, 20) == 0);
    uint8_t zero[3] = {0x00, 0x07, 0x00};
    assert(bitchat_net(zero, sizeof(zero)) == 0);

    puts("adv_test ok");
    return 0;
}
