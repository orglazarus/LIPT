-- SPDX-License-Identifier: MPL-2.0
on run argv
    set src to quoted form of item 1 of argv
    set sock to quoted form of item 2 of argv
    set digest to quoted form of item 3 of argv
    set sh to "set -eu; umask 077; d=$(/usr/bin/mktemp -d /private/tmp/lipt-net.XXXXXXXX); trap '/bin/rm -f \"$d/network\"; /bin/rmdir \"$d\"' EXIT; /bin/cp " & src & " \"$d/network\"; /bin/chmod 0700 \"$d/network\"; actual=$(/usr/bin/shasum -a 256 \"$d/network\" | /usr/bin/cut -d ' ' -f 1); test \"$actual\" = " & digest & "; \"$d/network\" " & sock & " >/dev/null"
    do shell script sh with administrator privileges
end run
