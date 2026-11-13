// Package redistest holds the integration tests of package redislimit. It is a separate Go
// module so that the Redis client and the in-memory Redis it tests against (and the newer Go
// version they ask for) stay out of the dependencies of everyone who imports auth-module.
//
// Run it with: make test-redis
package redistest
