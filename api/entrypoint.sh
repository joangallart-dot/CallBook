#!/bin/sh
set -e
# La carpeta data/ ve muntada des del NAS i pot pertanyer a un altre
# usuari; sense aixo, l usuari intern no hi podria escriure i la
# creacio del primer administrador fallaria.
mkdir -p /data
chown -R appuser:appuser /data
exec setpriv --reuid=appuser --regid=appuser --clear-groups "$@"
