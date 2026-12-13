FROM alpine:3.21 AS certs
RUN apk add --no-cache ca-certificates && mkdir -p -m 0700 /data && chown 65532:65532 /data

FROM scratch
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=certs --chown=65532:65532 /data /data
COPY zig-out-linux/bin/otelier /otelier
USER 65532:65532
EXPOSE 4318
ENTRYPOINT ["/otelier"]
CMD ["sidecar", "--dir", "/data", "--host", "0.0.0.0", "--port", "4318"]
