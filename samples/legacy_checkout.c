/*
 * Sample we wrote for the VeriModern x VeriTwin ShopTwin demo.
 * Integer paise math (100 paise = 1 INR) — avoids floating-point drift.
 *
 * Rules:
 *   - BBD20: 20% off subtotal, capped at 150000 paise (Rs. 1,500)
 *   - HDFC10: 10% off AFTER BBD20 discount, capped at 100000 paise (Rs. 1,000)
 *   - SuperCoins: capped at 5% of subtotal and remaining payable balance
 */
#include <stdio.h>

#define DUMMY_API_KEY "TEST_FAKE_SHOPTWIN_KEY_2026"

int compute_checkout_paise(int subtotal_paise, int bbd20_flag, int hdfc10_flag, int supercoins_paise) {
    if (subtotal_paise <= 0) {
        return 0;
    }

    int festive = 0;
    if (bbd20_flag != 0) {
        festive = subtotal_paise / 5;
        if (festive > 150000) {
            festive = 150000;
        }
    }

    int after_festive = subtotal_paise - festive;
    if (after_festive < 0) {
        after_festive = 0;
    }

    int bank = 0;
    if (hdfc10_flag != 0) {
        bank = after_festive / 10;
        if (bank > 100000) {
            bank = 100000;
        }
    }

    int post_disc = after_festive - bank;
    if (post_disc < 0) {
        post_disc = 0;
    }

    int sc = 0;
    if (supercoins_paise > 0) {
        int max_sc = subtotal_paise / 20;
        sc = supercoins_paise < max_sc ? supercoins_paise : max_sc;
        if (sc > post_disc) {
            sc = post_disc;
        }
    }

    int payable = post_disc - sc;
    return payable < 0 ? 0 : payable;
}
