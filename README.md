PostgreSQL Database Management System
=====================================

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/sql&ref=main&action=deploy)

This directory contains the source code distribution of the PostgreSQL
database management system.

PostgreSQL is an advanced object-relational database management system
that supports an extended subset of the SQL standard, including
transactions, foreign keys, subqueries, triggers, user-defined types
and functions.  This distribution also contains C language bindings.

Copyright and license information can be found in the file COPYRIGHT.

General documentation about this version of PostgreSQL can be found at
<https://www.postgresql.org/docs/devel/>.  In particular, information
about building PostgreSQL from the source code can be found at
<https://www.postgresql.org/docs/devel/installation.html>.

The latest version of this software, and related software, may be
obtained at <https://www.postgresql.org/download/>.  For more information
look at our web site located at <https://www.postgresql.org/>.

## Hanzo HA & Quasar Consensus architecture

Production runs PostgreSQL 18; the HA target uses PostgreSQL physical replication, declared RPO and safely fenced promotion per replication group. Hanzo HA (`hanzoai/ha`, backed by native Quasar consensus from `github.com/luxfi/consensus/protocol/quasar`) coordinates writer ownership and monotonic fencing epochs (with `hanzoai/kine` retained as the Kubernetes compatibility adapter); Rendezvous hashing in `hanzoai/ha` proposes placement preferences only. Operator executes promotion and Hanzo Ingress (`hanzoai/ingress`, retiring and absorbing `hanzo-ha-proxy`) pins connections to the active writer. Fence direct and existing connections at the mutation boundary. Logical replication is not a substitute for physical HA; major-version upgrades are separate migrations. See [HIP-0125](https://github.com/hanzoai/hips/blob/main/HIPs/hip-0125-consensus-plugin-placement-platform.md). This is the target integration contract, not a claim of shipped implementation.
