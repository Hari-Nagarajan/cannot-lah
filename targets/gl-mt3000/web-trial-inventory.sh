check_trial_file(){
  digest=$(awk -v name="$1" '$2 == name { print $1 }' "$transfer_dir/manifest")
  [ "${#digest}" = 64 ] || return 1
  echo "$digest  $2" | sha256sum -c - >/dev/null
}
install_trial_file(){
  case "$1" in
# destinations
    *) return 1 ;;
  esac
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || return 1
  cp "$transfer_dir/$1" "$destination" || return 1
  check_trial_file "$1" "$destination"
}
remove_trial_files(){
  for installed in __INSTALLED__; do rm -f "$work/$installed"; done
}
