# Shared by the installers: move a pre-rename (Sentinel) folder to its Aegida name.
# Sourced, not run. Kept free of launchctl/systemctl so tests/test_migration.py can drive it in a temp folder.

# move_dir OLD NEW
#   OLD missing          -> nothing to do (returns 0)
#   NEW missing or empty -> OLD is moved to NEW (owner, mode and contents unchanged; same filesystem = rename)
#   both have content    -> refuses and returns 1, so nothing is merged or overwritten
move_dir() {
  local old="$1" new="$2"
  [[ -e "$old" ]] || return 0
  if [[ -L "$old" ]]; then
    echo "  refusing: $old is a symlink" >&2
    return 1
  fi
  if [[ -e "$new" ]]; then
    if [[ -d "$new" && -z "$(ls -A "$new" 2>/dev/null)" ]]; then
      rmdir "$new"
    else
      echo "  refusing: both $old and $new exist; move or delete one by hand, then rerun" >&2
      return 1
    fi
  fi
  mkdir -p "$(dirname "$new")"
  mv "$old" "$new"
  echo "  moved $old -> $new"
}

# note_migrated DIR NEWNAME: leave a pointer in an old folder that has to stay for now
note_migrated() {
  [[ -d "$1" ]] || return 0
  printf 'This install was migrated to %s on %s.\nIt is safe to delete this folder once Aegida works.\n' \
    "$2" "$(date '+%F %T')" > "$1/MIGRATED-TO-AEGIDA" 2>/dev/null || true
}
