uzlib (zlib licence, see LICENSE), the inflater only: tinflate.c and what it links.
Copied from the copy in Momentum firmware `lib/uzlib`, which matches upstream pfalcon/uzlib.

Local changes, marked `flipper-bitchat:`
- tinflate.c: a negative (error) symbol or distance code from a malformed Huffman tree is
  rejected. Upstream indexes `dist_bits[-3]`, an out-of-bounds read found by fuzzing under ASAN.
- uzlib_conf.h: UZLIB_CONF_PARANOID_CHECKS on.
- tinflate.c: two casts so it builds with -Werror=sign-compare like the rest of the app.
