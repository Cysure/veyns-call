"""Makes an Android add-on name libnode.so as a dependency.

The prebuilt add-ons call Node's functions but do not list libnode.so, so Android can only
find those functions if Node was loaded as global. Listing it makes the add-on find Node
through its own dependencies instead. Usage: python link-android-addons.py in.node out.so
Needs LIEF (scripts/get-android.js puts it in vendor/android/pylib).
"""
import sys
import lief

src, dst = sys.argv[1], sys.argv[2]
binary = lief.parse(src)
names = [e.name for e in binary.dynamic_entries if isinstance(e, lief.ELF.DynamicEntryLibrary)]
if 'libnode.so' not in names:
    binary.add_library('libnode.so')
binary.write(dst)
check = lief.parse(dst)
print(dst, [e.name for e in check.dynamic_entries if isinstance(e, lief.ELF.DynamicEntryLibrary)])
