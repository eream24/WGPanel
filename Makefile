.PHONY: build test vet run-demo docker-build clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wgpanel ./cmd/wgpanel

test:
	go test ./...

vet:
	go vet ./...

run-demo:
	go run ./cmd/wgpanel mock-seed --data-dir /tmp/wgdemo
	WGPANEL_MOCK=1 WGPANEL_DATA_DIR=/tmp/wgdemo WGPANEL_LISTEN=:8080 WGPANEL_ADMIN_PASSWORD=demo ./wgpanel serve

docker-build:
	docker build -t wgpanel:latest .

clean:
	rm -f wgpanel
