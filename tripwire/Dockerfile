FROM alpine:3.22
RUN apk add --no-cache python3 py3-paho-mqtt
COPY tripwire.py /tripwire.py
CMD ["python3", "-u", "/tripwire.py"]
