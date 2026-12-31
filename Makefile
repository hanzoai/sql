.PHONY: build push run test clean

IMAGE := ghcr.io/hanzoai/sql
TAG := latest
SQL_MAJOR := 19

build:
	docker build --build-arg SQL_MAJOR=$(SQL_MAJOR) -t $(IMAGE):$(TAG) .

push: build
	docker push $(IMAGE):$(TAG)

run:
	docker run -d --name hanzo-sql \
		-e SQL_PASSWORD=hanzo \
		-e SQL_DB=hanzo \
		-e SQL_USER=hanzo \
		-p 5432:5432 \
		-p 9651:9651 \
		$(IMAGE):$(TAG)

test: run
	@echo "Waiting for sqld to start..."
	@sleep 5
	@docker exec hanzo-sql sql -U hanzo -d hanzo -c "CREATE EXTENSION IF NOT EXISTS vector; SELECT extversion FROM pg_extension WHERE extname='vector';"
	@docker stop hanzo-sql && docker rm hanzo-sql

clean:
	-docker stop hanzo-sql 2>/dev/null
	-docker rm hanzo-sql 2>/dev/null

.PHONY: test-ha
test-ha:
	GOWORK=off go -C cmd/sqlha test -race -p 2 -mod=readonly -count=1 -covermode=atomic -coverprofile=coverage.out ./...
	GOWORK=off go -C cmd/sqlha tool cover -func=coverage.out
