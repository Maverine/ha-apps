FROM alpine:3.22
RUN apk add --no-cache python3 py3-paho-mqtt tzdata
COPY portcheck.py adguard.py /
CMD ["python3", "-u", "/portcheck.py"]
