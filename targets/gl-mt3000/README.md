# Check the program on a lab router

This test copies the program and five example records to a GL-MT3000.
It checks whether the program can read and copy the records on the router.
For a test without a router, use the [local example](../../README.md#quickstart).

## Before you start

1. Use a lab GL-MT3000 with factory firmware `4.9.0-op24`.
2. Connect its local network port to the interface set in `CANNOTLAH_INTERFACE` on the lab Mac.
3. Disconnect all other network connections on the router. Check the wireless connections too.
4. Confirm that the router has no default route. This check alone cannot prove isolation.
5. Check the router identity against a previously verified Secure Shell (SSH) host key.
6. Confirm that the Mac has the dedicated key specified by `CANNOTLAH_SSH_KEY`.

The test cannot use a password if the key fails. Never send passwords through chat.

## Run the test

Run `make smoke` from the project directory on the Mac.
The test checks the board, processor type, firmware and routes.
It creates a temporary directory under `/tmp` and checks the program checksum.

| Step | Expected result |
| --- | --- |
| Check the input | Five valid records |
| Copy the records | Five records written and `complete` set to `true` |
| Check the copy | Five valid records and the same checksum as the copy on the Mac |
| Supply an empty JSON object | `invalid_event` and exit code 1 |

## Stop the test and check cleanup

Press Ctrl-C to stop the test. The script normally removes three test files and their directory.
A forced stop can leave files on the router.

1. Use the trusted connection to inspect `/tmp/cannotlah.*`.
2. Identify the directory for this test.
3. Remove only the test files and their empty directory.

To revoke access, use a separate verified administrator session.
Compare the public key with the Mac's `.pub` file.
Remove only the matching entry from the Dropbear list of authorized keys.
