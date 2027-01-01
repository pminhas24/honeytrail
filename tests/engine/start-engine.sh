#!/bin/bash
# Runs only wazuh-analysisd, the real rule engine, and wazuh-db inside the pinned manager
# image. No indexer, API or agents, so it starts in seconds.
set -euo pipefail
cp -a /var/ossec/data_tmp/permanent/var/ossec/. /var/ossec/
cp -a /var/ossec/data_tmp/exclusion/var/ossec/. /var/ossec/
cp /honeytrail/rules/*.xml /var/ossec/etc/rules/
cp /honeytrail/conf/ossec.conf /honeytrail/conf/local_internal_options.conf /var/ossec/etc/
chown -R root:wazuh /var/ossec/etc
chown -R wazuh:wazuh /var/ossec/etc/lists
/var/ossec/bin/wazuh-db
/var/ossec/bin/wazuh-analysisd -t
exec /var/ossec/bin/wazuh-analysisd -f
