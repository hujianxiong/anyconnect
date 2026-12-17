#!/bin/sh
# A fake Cisco `vpn` CLI for offline tests. It reproduces the parts of the real
# client's behaviour that the driver depends on: a startup banner that reports
# the *current* state (the source of the false-success bug), interactive
# Username/Password prompts on the controlling tty, and the "notice: Connected
# to <host>." line that names the server.
#
# FAKEVPN_STATE    path to a file holding "Disconnected" or "Connected:<host>"
# FAKEVPN_SCENARIO which connect behaviour to act out (default: simple)
# FAKEVPN_STATS    "notice" (default) prints the 4.x "notice: Connected to
#                  <host>." line; "addronly" prints only a Secure Client 5.x
#                  style "Server Address:" field, so the host is never named

set -u
: "${FAKEVPN_STATE:?FAKEVPN_STATE must be set}"
SCENARIO="${FAKEVPN_SCENARIO:-simple}"

current() { cat "$FAKEVPN_STATE" 2>/dev/null || echo Disconnected; }

banner() {
	echo "Cisco AnyConnect Secure Mobility Client (version 4.10.02086) ."
	echo ""
	case "$(current)" in
	Connected:*) echo "  >> state: Connected" ;;
	*)           echo "  >> state: Disconnected" ;;
	esac
	echo "  >> registered with local VPN subsystem."
}

case "${1:-}" in
state)
	banner
	exit 0
	;;
stats)
	banner
	cur=$(current)
	case "$cur" in
	Connected:*)
		if [ "${FAKEVPN_STATS:-notice}" = addronly ]; then
			echo ""
			echo "[ Connection Information ]"
			echo ""
			echo "    Connection State:            Connected"
			echo ""
			echo "[ Address Information ]"
			echo ""
			echo "    Server Address:              203.0.113.9"
		else
			echo "  >> notice: Connected to ${cur#Connected:}."
			echo ""
			echo "[ Connection Information ]"
			echo ""
			echo "    Connection State:            Connected"
		fi
		;;
	*)
		echo ""
		echo "[ Connection Information ]"
		echo ""
		echo "    Connection State:            Disconnected"
		;;
	esac
	exit 0
	;;
disconnect)
	echo Disconnected > "$FAKEVPN_STATE"
	banner
	exit 0
	;;
connect)
	;;
*)
	echo "usage: vpn [state|stats|connect|disconnect]" >&2
	exit 2
	;;
esac

host="${2:?connect needs a host}"
banner

case "$SCENARIO" in
conflict)
	echo "  >> error: Connect not available. Another AnyConnect application is running or this functionality was not requested by this application."
	exit 1
	;;
stale-banner)
	# Prints a Connected banner (because the state file says so) but does not
	# connect to anything. This is the regression: the driver used to read the
	# banner as proof of success.
	exit 0
	;;
esac

printf 'Username: '
read -r user
printf 'Password: '
read -r pass

case "$SCENARIO" in
wrongpw)
	echo ""
	echo "  >> Login failed."
	exit 1
	;;
userloop)
	# Rejects the login by restarting it, as some servers do instead of
	# printing a failure line.
	printf 'Username: '
	read -r user
	while : ; do sleep 1; done
	;;
hang)
	# Never answers again: exercises the connect timeout and child reaping.
	while : ; do sleep 1; done
	;;
esac

echo ""
echo "Connected:$host" > "$FAKEVPN_STATE"
echo "  >> notice: Connected to $host."
echo "  >> state: Connected"
exit 0
