
from smbguard.access import assess_share_access


result = assess_share_access(
    target="127.0.0.1",
    share_name="smblab",
    port=1445,
    read_test_file="access_probe.txt"
)

print("\nSMBGuard - SHARE ACCESS ASSESSMENT")
print("=" * 45)

print("Target:", result.target)
print("Share:", result.share_name)

print("\nSESSION INFORMATION")
print("Guest session:", result.guest_session)
print("Anonymous session:", result.anonymous_session)

print("\nACCESS TESTS")
print("Can connect:", result.can_connect)
print("Can list directory:", result.can_list)
print("Directory entries:", result.directory_entry_count)

print("\nFILE READ TEST")
print("Test file:", result.read_test_file)
print("Can read:", result.can_read_test_file)
print("Bytes read:", result.bytes_read)

if result.error:
    print("\nCONNECTION ERROR:", result.error)

if result.listing_error:
    print("\nLISTING ERROR:", result.listing_error)

if result.read_error:
    print("\nREAD ERROR:", result.read_error)

print("=" * 45)
