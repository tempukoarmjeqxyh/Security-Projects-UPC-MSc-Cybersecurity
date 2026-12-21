# ~/.bashrc: executed by bash(1) for non-login shells.
case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
HISTSIZE=1000
alias ll='ls -alF'
export AWS_PROFILE=prod
export NORDLYS_API_URL=http://api.nordlys.local/api/v1
