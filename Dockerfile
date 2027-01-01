FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /slow_cooker ./cmd/slow_cooker

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /slow_cooker /usr/local/bin/slow_cooker
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8666 8667 2222
ENTRYPOINT ["/usr/local/bin/slow_cooker"]
CMD ["serve"]
