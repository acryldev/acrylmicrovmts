GOAL:    a visitor to acryl.dev/acrylmicrovmts understands in half a minute why the server can keep
         secrets it cannot read: a password becomes a key it never sees; one wrapped key is derived into
         every other key; the relay verifies signatures and clocks without decrypting; a link is a key in
         the URL fragment; the server holds nothing but ciphertext.
OUTPUT:  HyperFrames, 1920 x 1080, 30 fps, silent (autoplays muted, looped, in the page hero).
         Rendered to docs/assets/video/how-it-works.mp4 (--crf 26), poster how-it-works.jpg at 23 s.
TIME:    36 s. 0-2 s opening frame (mark, wordmark, "Encrypted at rest. Blind by design."), then the
         story from 2 s: A password -> exportKey (server stores no verifier),
         B wrap one workspace key, derive folder/snapshot/title,
         C relay verifies signature and clock, reads nothing,
         D capability link with the key in the fragment, visitor reads, server cannot,
         E "Zero plaintext bytes. Nothing to leak.", then the opening frame again.
         Last frame equals the first.
LOOK:    same as video/acrylmicrovm-explainer (acryl.dev light ground, 56 px grid, Manrope captions,
         DM Mono labels, spectrum only on one caption word, card outlines).
TRUTH:   every label is a real property of the implementation in src/: no password hash exists, the
         workspace key is wrapped per device, the trace carries no keys, the relay verifies signatures
         and enforces clock +1, the fragment is not transmitted, the visitor reads via a per-snapshot
         key box. No timing numbers, no benchmark claims. Silent because it loops in the page hero.
