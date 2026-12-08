# bash completion for pqcheck
_pqcheck() {
  local cur prev cmds
  cur="${COMP_WORDS[COMP_CWORD]}"; prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="scan host web look osint import export verify scope selftest doctor keygen dash chain diff config report repo update-check serve version help"
  if [ "$COMP_CWORD" -eq 1 ]; then COMPREPLY=( $(compgen -W "$cmds" -- "$cur") ); return; fi
  case "$prev" in
    --out|--scope|--key|--previous|--import|--inputs|--ca) COMPREPLY=( $(compgen -f -- "$cur") ); return;;
    --to) COMPREPLY=( $(compgen -W "msf" -- "$cur") ); return;;
    --format) COMPREPLY=( $(compgen -W "rc xml" -- "$cur") ); return;;
    --from) COMPREPLY=( $(compgen -W "msf" -- "$cur") ); return;;
  esac
  case "${COMP_WORDS[1]}" in
    scope) COMPREPLY=( $(compgen -W "add show" -- "$cur") ); return;;
  esac
  if [[ "$cur" == -* ]]; then COMPREPLY=( $(compgen -W "--scope --own --out --key --by --org --previous --host --ports --max-hosts --timeout --import --inputs --trust-key-id --to --from --format --workspace --probe --ca --help" -- "$cur") ); else COMPREPLY=( $(compgen -f -- "$cur") ); fi
}
complete -F _pqcheck pqcheck
