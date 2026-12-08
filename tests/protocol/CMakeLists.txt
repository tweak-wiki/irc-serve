# Protocol tests
add_executable(test_message_parse test_message_parse.c)
add_executable(test_message_format test_message_format.c)
add_executable(test_valid_nick test_valid_nick.c)
add_executable(test_ascii_fold test_ascii_fold.c)
add_executable(test_cap_bounds test_cap_bounds.c)
add_executable(test_cap_ls_multiline test_cap_ls_multiline.c)
add_executable(test_strip_parity test_strip_parity.c)
add_executable(test_sha256 test_sha256.c)

target_link_libraries(test_message_parse PRIVATE irc_core)
target_link_libraries(test_message_format PRIVATE irc_core)
target_link_libraries(test_valid_nick PRIVATE irc_core)
target_link_libraries(test_ascii_fold PRIVATE irc_core)
target_link_libraries(test_strip_parity PRIVATE irc_core)
# irc_core only, and NOT the integration harness: tests/protocol/ does not link
# test_harness and test_cap_bounds does not need it -- it is a unit sweep over one
# function, with its own failure reporting in the assert(3) style the rest of this
# directory uses. See the file header for why that is the shape here.
target_link_libraries(test_cap_bounds PRIVATE irc_core)
target_link_libraries(test_cap_ls_multiline PRIVATE irc_core)
target_link_libraries(test_sha256 PRIVATE irc_core)

add_test(NAME MessageParse COMMAND test_message_parse)
add_test(NAME MessageFormat COMMAND test_message_format)
add_test(NAME ValidNick COMMAND test_valid_nick)
add_test(NAME AsciiFold COMMAND test_ascii_fold)
add_test(NAME CapBounds COMMAND test_cap_bounds)
add_test(NAME StripParity COMMAND test_strip_parity)
add_test(NAME CapLsMultiline COMMAND test_cap_ls_multiline)
add_test(NAME Sha256 COMMAND test_sha256)
set_tests_properties(MessageParse PROPERTIES LABELS Protocol)
set_tests_properties(MessageFormat PROPERTIES LABELS Protocol)
set_tests_properties(ValidNick PROPERTIES LABELS Protocol)
set_tests_properties(AsciiFold PROPERTIES LABELS Protocol)
set_tests_properties(CapBounds PROPERTIES LABELS Protocol)
set_tests_properties(StripParity PROPERTIES LABELS Protocol)
set_tests_properties(CapLsMultiline PROPERTIES LABELS Protocol)
set_tests_properties(Sha256 PROPERTIES LABELS Protocol)
# test_multi_prefix MOVED to tests/integration/ for the reason
# test_cap_negotiation did: a `353` roster is produced by a server over a socket,
# and a test that cannot reach one cannot tell "one prefix per member" from "this
# node has no multi-prefix capability at all". The CTest NAME is unchanged, so
# tests/known_skips.txt's line for it matched a test that still existed while it
# moved.
