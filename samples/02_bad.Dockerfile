FROM ubuntu:latest
ENV DB_PASSWORD=hunter2-fake-value
ARG API_TOKEN=fake-token-0000
RUN apt-get update
RUN apt-get install -y curl git
RUN mkdir -p /app
COPY . /app
RUN pip3 install flask requests
RUN pip3 install -r /app/requirements.txt
ADD https://example.com/tool.sh /tmp/tool.sh
ADD app.tar.gz /opt/
ADD config.yml /etc/app/
EXPOSE 22 8080
CMD ["python3", "/app/main.py"]
