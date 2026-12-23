
from smbguard.shares import enumerate_shares


result = enumerate_shares(
    target="127.0.0.1",
    port=1445
)

print("\nSMBGuard - SHARE ENUMERATION")
print("=" * 40)

print("Target:", result.target)
print("Port:", result.port)

print("\nSESSION INFORMATION")
print("Guest session:", result.guest_session)
print("Anonymous session:", result.anonymous_session)

if result.error:
    print("\nENUMERATION FAILED")
    print(result.error)

else:
    print("\nDISCOVERED SHARES")
    print("Total:", len(result.shares))

    for share in result.shares:
        print("\nShare:", share.name)
        print("Type:", share.share_type_name)
        print("Comment:", share.comment)
        print("Hidden:", share.is_hidden)
        print("Special:", share.is_special)
        print("Temporary:", share.is_temporary)
        print("-" * 30)
