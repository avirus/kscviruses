FROM registry.access.redhat.com/ubi10/python-312-minimal
USER root
LABEL maintainer="aVirus"\
      service="KSC virus events monitor" \
      version="1"
ADD requirements.txt /root/requirements.txt
RUN pip3 install -r /root/requirements.txt
ADD KlAkOAPI-1.0.0.0 /root/KlAkOAPI-1.0.0.0
RUN pip3 install /root/KlAkOAPI-1.0.0.0
ADD kscviruses.py /root/kscviruses.py
CMD python /root/kscviruses.py

