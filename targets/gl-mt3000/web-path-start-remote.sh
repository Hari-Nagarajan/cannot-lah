set -eu
files='__FILES__'
transfer_dir=$(mktemp -d /tmp/cannotlah-transfer.XXXXXX)
cleanup(){
  for file in $files; do rm -f "$transfer_dir/$file"; done
  rmdir "$transfer_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tar -xf - -C "$transfer_dir"
(
  cd "$transfer_dir"
  for file in $files; do [ -f "$file" ] && [ ! -L "$file" ] || exit 1; done
  for file in * .[!.]* ..?*; do
    if [ -e "$file" ] || [ -L "$file" ]; then
      case " $files " in *" $file "*) ;; *) exit 1 ;; esac
    fi
  done
  echo '__DIGEST__  manifest' | sha256sum -c - >/dev/null
  sha256sum -c manifest >/dev/null
  sh runner.sh "$transfer_dir"
)
