#!/bin/bash
# Homestead fork only: build the server the way zpt-artix packages it (plus tests=true) in an
# archlinux:base-devel container, and run the unit-test groups one at a time.
# Used by .github/workflows/fork-ci.yml and upstream-merge.yml.
#   arch-build-test.sh deps   install the build dependencies (PKGBUILD makedepends + depends)
#   arch-build-test.sh build  configure into build/, then compile
#   arch-build-test.sh test   run each unit-test group; writes tests.md; fails on a new failure
set -euo pipefail

# Groups that fail on master today; reported, but they do not fail the run. Space-separated.
# Superseded: listed protocol_xigetselectedevents_test, protocol_xipassivegrabdevice_test and
# protocol_eventconvert_test until the merge of upstream ac87c142b made them pass.
KNOWN_FAILURES=""

case "${1:-}" in
deps)
    pacman -Syu --noconfirm --needed meson dbus libbsd libdrm libepoxy libglvnd libpciaccess libtirpc \
        libxau libxcvt libxdmcp libxfont2 libxshmfence nettle pixman systemd-libs xkeyboard-config \
        xorg-setxkbmap xorg-xkbcomp mesa xorg-util-macros xorgproto libx11 libxkbfile libxres systemd \
        xorg-font-util xtrans
    ;;
build)
    # zpt-artix's PKGBUILD options, except tests=true. Configure fails in seconds, before the compile.
    arch-meson . build -D xorg=true -D glamor=true -D udev=true -D systemd_logind=true \
        -D seatd_libseat=false -D xvfb=false -D xnest=false -D suid_wrapper=false \
        -D legacy_nvidia_padding=false -D xkb_dir=/usr/share/X11/xkb -D xkb_output_dir=/var/lib/xkb \
        -D tests=true
    meson compile -C build
    ;;
test)
    # A group passes only on exit 0 with " Pass" and no " FAIL". Superseded: test/tests-common.c
    # exited 0 when a group died from an assert after an earlier test in it passed; it now
    # exits 1 (upstream 086fcb472; the fork's own fix exited 128 + the signal until the merge
    # of ac87c142b), and the " FAIL" check stays as a second guard.
    bad= ; fixed=
    echo '| Group | Result |' > tests.md; echo '|---|---|' >> tests.md
    for g in $(grep -oP '^\s*run_test\(\K\w+' test/tests.c); do
        rc=0; out=$(cd build && XLIBRE_TEST=$g timeout 300 ./test/tests 2>&1) || rc=$?
        if [ $rc -ne 0 ] || grep -q ' FAIL' <<<"$out"; then r=fail
        elif grep -q ' Pass' <<<"$out"; then r=pass
        else r='not built'; fi
        known=; [[ " $KNOWN_FAILURES " == *" $g "* ]] && known=1
        if [ "$r" = fail ] && [ -n "$known" ]; then r='fail (known)'
        elif [ "$r" = fail ]; then bad="$bad $g"; echo "::group::$g output"; tail -30 <<<"$out"; echo '::endgroup::'
        elif [ "$r" = pass ] && [ -n "$known" ]; then r='pass (known failure now passes)'; fixed="$fixed $g"; fi
        echo "| $g | $r |" >> tests.md
    done
    [ -z "$fixed" ] || echo "Known failures that now pass:$fixed" >> tests.md
    [ -z "$bad" ] || echo "New failures:$bad" >> tests.md
    cat tests.md
    [ -z "$bad" ]
    ;;
*)
    echo "usage: $0 deps|build|test" >&2
    exit 2
    ;;
esac
