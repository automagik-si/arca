//! Single-writer leases and a bounded queue of references to wake requests.
//! A wake can join a generation but never obtains the writer's lease.
use crate::{
    client::Clock,
    journal::{Error, Journal},
    wire::{Digest, ElasticityTier, Id, OpId, ResourceKey},
};
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS witness(
    scope BLOB PRIMARY KEY, generation INTEGER NOT NULL, epoch INTEGER NOT NULL,
    issued_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS wake_limits(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), items INTEGER NOT NULL,
    bytes INTEGER NOT NULL, ttl_ms INTEGER NOT NULL, per_tenant INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS wake(
    tenant BLOB NOT NULL, op_id BLOB NOT NULL, scope BLOB NOT NULL,
    generation INTEGER NOT NULL, bytes INTEGER NOT NULL, expires_ms INTEGER NOT NULL,
    result BLOB, PRIMARY KEY(tenant,op_id)
) STRICT;
CREATE INDEX IF NOT EXISTS wake_expiry ON wake(expires_ms);";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeKey {
    pub(crate) tenant: Digest,
    pub(crate) scope: Digest,
    pub(crate) workload: Digest,
    pub(crate) tier: ElasticityTier,
}

impl ScopeKey {
    pub fn new(
        workload: &ResourceKey,
        tier: ElasticityTier,
        shard: Option<&Id>,
    ) -> Result<Self, Error> {
        if (tier == ElasticityTier::E0) != shard.is_none() {
            return Err(Error::Denied);
        }
        let tenant = Digest::of(workload.scope.tenant.as_str().as_bytes());
        let workload = Self::workload_id(workload)?;
        let bytes = serde_json::to_vec(&(&workload, tier, shard)).map_err(|_| Error::Denied)?;
        Ok(Self {
            tenant,
            workload,
            tier,
            scope: Digest::of(&bytes),
        })
    }

    pub(crate) fn workload_id(key: &ResourceKey) -> Result<Digest, Error> {
        Ok(Digest::of(
            &serde_json::to_vec(key).map_err(|_| Error::Denied)?,
        ))
    }
}

#[derive(Debug)]
pub struct WitnessLease {
    pub(crate) key: ScopeKey,
    pub(crate) generation: u64,
    pub(crate) epoch: u64,
}

impl WitnessLease {
    pub fn fence(&self) -> (u64, u64) {
        (self.generation, self.epoch)
    }

    pub(crate) fn validate(&self, db: &Connection, now: u64) -> Result<(), Error> {
        let valid: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM witness WHERE scope=?1 AND generation=?2 AND epoch=?3
             AND issued_ms<=?4 AND expires_ms>?4)",
            params![self.key.scope.0, self.generation, self.epoch, now],
            |r| r.get(0),
        )?;
        if !valid {
            return Err(Error::Fenced);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WakeLimits {
    pub max_items: u64,
    pub max_bytes: u64,
    pub ttl_ms: u64,
    pub per_tenant: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Wake {
    pub op_id: OpId,
    pub generation: u64,
    pub expires_ms: u64,
    pub result: Option<Digest>,
}

fn limits(db: &Connection) -> Result<WakeLimits, Error> {
    db.query_row(
        "SELECT items,bytes,ttl_ms,per_tenant FROM wake_limits WHERE singleton=1",
        [],
        |r| {
            Ok(WakeLimits {
                max_items: r.get(0)?,
                max_bytes: r.get(1)?,
                ttl_ms: r.get(2)?,
                per_tenant: r.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or(Error::Denied)
}

fn deadline(start: u64, ttl: u64) -> Result<u64, Error> {
    if ttl == 0 {
        return Err(Error::Expired);
    }
    start
        .checked_add(ttl)
        .filter(|v| i64::try_from(*v).is_ok())
        .ok_or(Error::Overflow)
}

fn next_generation(db: &Connection, key: &ScopeKey, now: u64) -> Result<(u64, u64, bool), Error> {
    let current = db
        .query_row(
            "SELECT generation,epoch,expires_ms FROM witness WHERE scope=?",
            [key.scope.0],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            },
        )
        .optional()?;
    let (generation, epoch, expires) = match current {
        Some(row) => row,
        None => {
            // Never reset a missing fence on a scope with an operation history.
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE scope=?)",
                [key.scope.0],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(Error::Fenced);
            }
            (0, 0, 0)
        }
    };
    if expires > now {
        return Ok((generation, epoch, true));
    }
    Ok((
        generation.checked_add(1).ok_or(Error::Overflow)?,
        epoch.checked_add(1).ok_or(Error::Overflow)?,
        false,
    ))
}

fn wake_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Wake> {
    Ok(Wake {
        op_id: Digest(r.get(0)?),
        generation: r.get(1)?,
        expires_ms: r.get(2)?,
        result: r.get::<_, Option<_>>(3)?.map(Digest),
    })
}

impl<C: Clock> Journal<C> {
    pub fn acquire(&mut self, key: &ScopeKey, ttl_ms: u64) -> Result<WitnessLease, Error> {
        let (tx, now) = self.write()?;
        let expires = deadline(now, ttl_ms)?;
        let (generation, epoch, active) = next_generation(&tx, key, now)?;
        if active {
            return Err(Error::Conflict);
        }
        tx.execute(
            "INSERT OR REPLACE INTO witness VALUES(?,?,?,?,?)",
            params![key.scope.0, generation, epoch, now, expires],
        )?;
        tx.execute(
            "UPDATE wake SET generation=? WHERE scope=? AND result IS NULL AND expires_ms>?",
            params![generation, key.scope.0, now],
        )?;
        tx.commit()?;
        Ok(WitnessLease {
            key: key.clone(),
            generation,
            epoch,
        })
    }

    pub fn validate(&self, lease: &WitnessLease) -> Result<(), Error> {
        lease.validate(&self.db, self.clock.now_ms())
    }

    /// Every writer, including a restarted one, uses the same admission limits.
    pub fn set_wake_limits(&mut self, config: WakeLimits) -> Result<(), Error> {
        let (tx, _) = self.write()?;
        if config.ttl_ms == 0 {
            return Err(Error::Denied);
        }
        tx.execute(
            "INSERT OR IGNORE INTO wake_limits VALUES(1,?,?,?,?)",
            params![
                config.max_items,
                config.max_bytes,
                config.ttl_ms,
                config.per_tenant
            ],
        )?;
        if limits(&tx)? != config {
            return Err(Error::Conflict);
        }
        Ok(tx.commit()?)
    }

    /// Only the stable operation reference is persisted. Charge the full
    /// request size against capacity even though the payload stays upstream.
    pub fn enqueue(
        &mut self,
        key: &ScopeKey,
        op: &OpId,
        bytes: u64,
        submitted_ms: u64,
    ) -> Result<Wake, Error> {
        let (tx, now) = self.write()?;
        let limits = limits(&tx)?;
        tx.execute("DELETE FROM wake WHERE expires_ms<=?", [now])?;
        let existing = tx.query_row(
            "SELECT op_id,generation,expires_ms,result,scope,bytes FROM wake WHERE tenant=? AND op_id=?",
            params![key.tenant.0, op.0],
            |r| Ok((wake_row(r)?, Digest(r.get(4)?), r.get::<_,u64>(5)?)),
        ).optional()?;
        if let Some((wake, scope, size)) = existing {
            if scope != key.scope || bytes != size {
                return Err(Error::Conflict);
            }
            return Ok(wake);
        }
        let expires = deadline(submitted_ms, limits.ttl_ms)?;
        if submitted_ms > now || expires <= now || bytes == 0 || bytes > limits.max_bytes {
            return Err(Error::RetryAfter { ms: 0 });
        }
        let (items, total, tenant, first): (u64, u64, u64, Option<u64>) = tx.query_row(
            "SELECT count(*),coalesce(sum(bytes),0),count(*) FILTER(WHERE tenant=?),min(expires_ms)
             FROM wake WHERE result IS NULL",
            [key.tenant.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        if items >= limits.max_items
            || tenant >= limits.per_tenant
            || total
                .checked_add(bytes)
                .is_none_or(|n| n > limits.max_bytes)
        {
            return Err(Error::RetryAfter {
                ms: first.unwrap_or(now).saturating_sub(now),
            });
        }
        let (generation, _, _) = next_generation(&tx, key, now)?;
        tx.execute(
            "INSERT INTO wake VALUES(?,?,?,?,?,?,NULL)",
            params![key.tenant.0, op.0, key.scope.0, generation, bytes, expires],
        )?;
        tx.commit()?;
        Ok(Wake {
            op_id: op.clone(),
            generation,
            expires_ms: expires,
            result: None,
        })
    }

    pub fn pending(&self, key: &ScopeKey) -> Result<Vec<Wake>, Error> {
        let mut query = self.db.prepare(
            "SELECT op_id,generation,expires_ms,result FROM wake WHERE scope=? AND result IS NULL
             AND expires_ms>? ORDER BY rowid",
        )?;
        Ok(query
            .query_map(params![key.scope.0, self.clock.now_ms()], wake_row)?
            .collect::<Result<_, _>>()?)
    }

    pub fn complete(
        &mut self,
        lease: &WitnessLease,
        op: &OpId,
        result: &Digest,
    ) -> Result<(), Error> {
        let (tx, now) = self.write()?;
        lease.validate(&tx, now)?;
        if tx.execute(
            "UPDATE wake SET result=?1 WHERE scope=?2 AND op_id=?3 AND generation=?4
            AND expires_ms>?5 AND (result IS NULL OR result=?1)",
            params![result.0, lease.key.scope.0, op.0, lease.generation, now],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        Ok(tx.commit()?)
    }
}
