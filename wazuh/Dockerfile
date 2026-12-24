# Wazuh manager — 연습장용. 접속 로그를 실시간으로 읽어 rules/wazuh/*.xml 로 판정한다.
FROM wazuh/wazuh-manager:5.0.0@sha256:ae653083a01e0cd7c442e21e903e1f55184a331ef9269ecbbafee8866ad4c171
COPY lab-init.sh /etc/cont-init.d/1-lab-config
COPY localfile.xml /lab/localfile.xml
# filebeat(경보 → Wazuh indexer)는 쓰지 않는다 — 경보는 alerts.json 을 detector 가 직접 읽는다
RUN chmod 755 /etc/cont-init.d/1-lab-config && rm -rf /etc/services.d/filebeat
