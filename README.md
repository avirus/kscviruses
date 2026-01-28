# Kaspersky Security Center (KSC) virus events monitor
This is a docker that notify via telegram about virus events in Kaspersky Security Center via OpenAPI

## KlAkOAPI download links
https://support.kaspersky.com/help/KSC/15.3/KSCAPI/common/KlAkOAPI-15.3.tar.gz
actual link can be found at https://support.kaspersky.com/ksc/15.1/211453?page=help

## installation
download and unpack KlAkOAPI-15.3.tar.gz into project folder.
configure kav.ini file in data directory
run "docker compose build&&docker compose  up -d"
