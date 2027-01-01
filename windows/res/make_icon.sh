#!/bin/sh
# Rebuilds shield.png from the console's favicon (needs librsvg2-bin).
cd "$(dirname "$0")" && rsvg-convert -w 256 -h 256 ../../aegida_console/static/favicon.svg -o shield.png
