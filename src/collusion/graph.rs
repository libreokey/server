//! Rust `petgraph` collusion graph builder, multi-signal risk scorer, and ring cluster detector.
//!
//! Builds two complementary `petgraph` representations from recent [`PairTelemetryEvent`] records:
//! 1. **Directed interaction graph (`DiGraph<Uuid, DirectedEdgeStats>`)** capturing per-direction
//!    discard volume, `işler taş` / real-Okey fouls, discard pickups, and one-sided losses.
//! 2. **Suspicion graphs** (directed for [`petgraph::algo::tarjan_scc`] cycle/ring detection and
//!    undirected `UnGraph<Uuid, f64>` for triangle clique & connected-component analysis) so
//!    multi-account collusion rings (`cluster_size >= 3`) receive the configured
//!    `ring_cluster_boost`.
//!
//! Every threshold, minimum sample size, signal weight, ring boost, and separation TTL is read
//! strictly from [`AntiCheatSection`] / [`crate::config::CollusionConfig`].

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex, UnGraph};
use petgraph::visit::Bfs;
use uuid::Uuid;

use crate::collusion::{AccountPair, PairTelemetryEvent, SeparatedPairRecord};
use crate::config::AntiCheatSection;

/// Summary returned by a single [`analyze_collusion_graph`] execution.
#[derive(Debug, Clone, PartialEq)]
pub struct CollusionAnalysisReport {
    /// Total number of distinct human accounts (graph vertices) analyzed.
    pub accounts_analyzed: usize,
    /// Total number of distinct unordered account pairs evaluated.
    pub pairs_evaluated: usize,
    /// Total number of directed interaction edges constructed in the `petgraph::DiGraph`.
    pub directed_edges: usize,
    /// Number of multi-account collusion rings (`cluster_size >= 3`) detected.
    pub ring_clusters_detected: usize,
    /// Account pairs exceeding `anti_cheat.collusion_threshold` to separate in matchmaking.
    pub flagged_pairs: Vec<SeparatedPairRecord>,
}

#[derive(Debug, Default, Clone)]
struct DirectedEdgeStats {
    discards_to_target: u64,
    isler_tas_fed_to_target: u64,
    discard_pickups_by_target: u64,
    losses_to_target: u64,
    decisive_opposing_matches: u64,
}

#[derive(Debug, Clone)]
struct CandidatePairEval {
    pair: AccountPair,
    shared_matches: u32,
    co_seating_score: f64,
    feeding_score: f64,
    one_sided_loss_score: f64,
    base_risk: f64,
    ab_directional_suspicion: f64,
    ba_directional_suspicion: f64,
}

/// Runs pure `petgraph` collusion graph analysis over `events` using all thresholds and weights
/// configured in `anti_cheat`.
pub fn analyze_collusion_graph(
    events: &[PairTelemetryEvent],
    anti_cheat: &AntiCheatSection,
    now: DateTime<Utc>,
) -> CollusionAnalysisReport {
    let cfg = &anti_cheat.collusion;
    if events.is_empty() || !cfg.enabled {
        return CollusionAnalysisReport {
            accounts_analyzed: 0,
            pairs_evaluated: 0,
            directed_edges: 0,
            ring_clusters_detected: 0,
            flagged_pairs: Vec::new(),
        };
    }

    // Track distinct matches played per account and distinct matches shared per canonical pair.
    let mut account_matches: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    let mut pair_matches: HashMap<AccountPair, HashSet<Uuid>> = HashMap::new();

    // Build petgraph::DiGraph<Uuid, DirectedEdgeStats>.
    let mut graph: DiGraph<Uuid, DirectedEdgeStats> = DiGraph::new();
    let mut node_indices: HashMap<Uuid, NodeIndex> = HashMap::new();

    for event in events {
        let Some(pair) = AccountPair::canonical(event.source_account_id, event.target_account_id)
        else {
            continue;
        };

        account_matches
            .entry(event.source_account_id)
            .or_default()
            .insert(event.match_id);
        account_matches
            .entry(event.target_account_id)
            .or_default()
            .insert(event.match_id);
        pair_matches.entry(pair).or_default().insert(event.match_id);

        let src_idx = *node_indices
            .entry(event.source_account_id)
            .or_insert_with(|| graph.add_node(event.source_account_id));
        let dst_idx = *node_indices
            .entry(event.target_account_id)
            .or_insert_with(|| graph.add_node(event.target_account_id));

        let edge_idx = match graph.find_edge(src_idx, dst_idx) {
            Some(existing) => existing,
            None => graph.add_edge(src_idx, dst_idx, DirectedEdgeStats::default()),
        };

        if let Some(edge) = graph.edge_weight_mut(edge_idx) {
            edge.discards_to_target += u64::from(event.discards_to_target);
            edge.isler_tas_fed_to_target += u64::from(event.isler_tas_fed_to_target);
            edge.discard_pickups_by_target += u64::from(event.discard_pickups_by_target);
            if event.decisive_opposing_match {
                edge.decisive_opposing_matches += 1;
                if event.source_lost_to_target {
                    edge.losses_to_target += 1;
                }
            }
        }
    }

    let weight_sum =
        (cfg.weight_co_seating + cfg.weight_isler_tas_feeding + cfg.weight_one_sided_loss)
            .max(f64::EPSILON);
    let min_decisive_opposing = u64::from((cfg.min_shared_matches / 2).max(1));

    let mut candidates: Vec<CandidatePairEval> = Vec::with_capacity(pair_matches.len());

    for (pair, shared_set) in &pair_matches {
        let shared_matches = u32::try_from(shared_set.len()).unwrap_or(u32::MAX);
        if shared_matches < cfg.min_shared_matches {
            continue;
        }

        let matches_a = account_matches
            .get(&pair.account_a)
            .map_or(0, HashSet::len)
            .max(1);
        let matches_b = account_matches
            .get(&pair.account_b)
            .map_or(0, HashSet::len)
            .max(1);
        let min_total_matches = matches_a.min(matches_b) as f64;

        let co_seating_rate = f64::from(shared_matches) / min_total_matches;
        let co_seating_score = (co_seating_rate / cfg.co_seating_rate_threshold).clamp(0.0, 1.0);

        let idx_a = node_indices[&pair.account_a];
        let idx_b = node_indices[&pair.account_b];

        let stats_ab = graph
            .find_edge(idx_a, idx_b)
            .and_then(|e| graph.edge_weight(e));
        let stats_ba = graph
            .find_edge(idx_b, idx_a)
            .and_then(|e| graph.edge_weight(e));

        let feed_ab = directional_feeding_score(
            stats_ab,
            u64::from(cfg.min_feeding_discards),
            cfg.isler_tas_feed_rate_threshold,
        );
        let feed_ba = directional_feeding_score(
            stats_ba,
            u64::from(cfg.min_feeding_discards),
            cfg.isler_tas_feed_rate_threshold,
        );
        let feeding_score = feed_ab.max(feed_ba);

        let loss_ab = directional_loss_score(
            stats_ab,
            min_decisive_opposing,
            cfg.one_sided_loss_rate_threshold,
        );
        let loss_ba = directional_loss_score(
            stats_ba,
            min_decisive_opposing,
            cfg.one_sided_loss_rate_threshold,
        );
        let one_sided_loss_score = loss_ab.max(loss_ba);

        let base_risk = ((cfg.weight_co_seating * co_seating_score
            + cfg.weight_isler_tas_feeding * feeding_score
            + cfg.weight_one_sided_loss * one_sided_loss_score)
            / weight_sum)
            .clamp(0.0, 1.0);

        candidates.push(CandidatePairEval {
            pair: *pair,
            shared_matches,
            co_seating_score,
            feeding_score,
            one_sided_loss_score,
            base_risk,
            ab_directional_suspicion: feed_ab.max(loss_ab),
            ba_directional_suspicion: feed_ba.max(loss_ba),
        });
    }

    // Build suspicion graphs to detect multi-account collusion rings (cluster_size >= 3).
    // A pair enters the elevated-risk graph if its base_risk is within ring_cluster_boost of the
    // collusion threshold (floored at 0.50 so completely benign pairs cannot form rings).
    let elevated_cutoff = (anti_cheat.collusion_threshold - cfg.ring_cluster_boost).max(0.50);

    let mut undirected_risk: UnGraph<Uuid, f64> = UnGraph::new_undirected();
    let mut undirected_nodes: HashMap<Uuid, NodeIndex> = HashMap::new();

    let mut directed_suspicion: DiGraph<Uuid, f64> = DiGraph::new();
    let mut directed_nodes: HashMap<Uuid, NodeIndex> = HashMap::new();

    for cand in &candidates {
        if cand.base_risk >= elevated_cutoff {
            let ua = *undirected_nodes
                .entry(cand.pair.account_a)
                .or_insert_with(|| undirected_risk.add_node(cand.pair.account_a));
            let ub = *undirected_nodes
                .entry(cand.pair.account_b)
                .or_insert_with(|| undirected_risk.add_node(cand.pair.account_b));
            undirected_risk.update_edge(ua, ub, cand.base_risk);
        }

        if cand.ab_directional_suspicion >= 0.50 {
            let da = *directed_nodes
                .entry(cand.pair.account_a)
                .or_insert_with(|| directed_suspicion.add_node(cand.pair.account_a));
            let db = *directed_nodes
                .entry(cand.pair.account_b)
                .or_insert_with(|| directed_suspicion.add_node(cand.pair.account_b));
            directed_suspicion.update_edge(da, db, cand.ab_directional_suspicion);
        }
        if cand.ba_directional_suspicion >= 0.50 {
            let da = *directed_nodes
                .entry(cand.pair.account_a)
                .or_insert_with(|| directed_suspicion.add_node(cand.pair.account_a));
            let db = *directed_nodes
                .entry(cand.pair.account_b)
                .or_insert_with(|| directed_suspicion.add_node(cand.pair.account_b));
            directed_suspicion.update_edge(db, da, cand.ba_directional_suspicion);
        }
    }

    // 1. Strongly connected components of size >= 3 on the directed suspicion graph (feeding/loss cycles).
    let mut scc_cluster_sizes: HashMap<Uuid, usize> = HashMap::new();
    let mut ring_clusters_detected = 0usize;
    for component in tarjan_scc(&directed_suspicion) {
        if component.len() >= 3 {
            ring_clusters_detected += 1;
            for node_idx in &component {
                let account = directed_suspicion[*node_idx];
                scc_cluster_sizes.insert(account, component.len());
            }
        }
    }

    // 2. Undirected connected components of size >= 3 on the elevated-risk graph.
    let mut undirected_component_sizes: HashMap<Uuid, usize> = HashMap::new();
    let mut visited: HashSet<NodeIndex> = HashSet::new();
    for start in undirected_risk.node_indices() {
        if !visited.insert(start) {
            continue;
        }
        let mut comp_nodes = vec![start];
        let mut bfs = Bfs::new(&undirected_risk, start);
        while let Some(nx) = bfs.next(&undirected_risk) {
            if visited.insert(nx) {
                comp_nodes.push(nx);
            }
        }
        let comp_size = comp_nodes.len();
        if comp_size >= 3 {
            let mut already_counted_via_scc = false;
            for &nx in &comp_nodes {
                let acc = undirected_risk[nx];
                undirected_component_sizes.insert(acc, comp_size);
                if scc_cluster_sizes.contains_key(&acc) {
                    already_counted_via_scc = true;
                }
            }
            if !already_counted_via_scc {
                ring_clusters_detected += 1;
            }
        }
    }

    let expires_at = now + Duration::hours(i64::from(cfg.separation_ttl_hours));
    let mut flagged_pairs = Vec::new();

    for cand in candidates {
        let scc_size = match (
            scc_cluster_sizes.get(&cand.pair.account_a),
            scc_cluster_sizes.get(&cand.pair.account_b),
        ) {
            (Some(&sa), Some(&sb)) => sa.min(sb),
            _ => 0,
        };

        let undirected_size = match (
            undirected_component_sizes.get(&cand.pair.account_a),
            undirected_component_sizes.get(&cand.pair.account_b),
        ) {
            (Some(&ua), Some(&ub)) => ua.min(ub),
            _ => 0,
        };

        let in_triangle = match (
            undirected_nodes.get(&cand.pair.account_a),
            undirected_nodes.get(&cand.pair.account_b),
        ) {
            (Some(&na), Some(&nb)) => {
                let neighbors_a: HashSet<NodeIndex> = undirected_risk.neighbors(na).collect();
                undirected_risk
                    .neighbors(nb)
                    .any(|w| w != na && neighbors_a.contains(&w))
            }
            _ => false,
        };

        let cluster_size = scc_size
            .max(undirected_size)
            .max(if in_triangle { 3 } else { 2 });

        let risk_score = if cluster_size >= 3 {
            (cand.base_risk + cfg.ring_cluster_boost).min(1.0)
        } else {
            cand.base_risk
        };

        if risk_score >= anti_cheat.collusion_threshold {
            flagged_pairs.push(SeparatedPairRecord {
                pair: cand.pair,
                risk_score,
                co_seating_score: cand.co_seating_score,
                feeding_score: cand.feeding_score,
                one_sided_loss_score: cand.one_sided_loss_score,
                shared_matches: cand.shared_matches,
                cluster_size: u32::try_from(cluster_size).unwrap_or(u32::MAX),
                detected_at: now,
                expires_at,
                updated_at: now,
            });
        }
    }

    flagged_pairs.sort_by(|a, b| {
        b.risk_score
            .total_cmp(&a.risk_score)
            .then_with(|| a.pair.cmp(&b.pair))
    });

    CollusionAnalysisReport {
        accounts_analyzed: graph.node_count(),
        pairs_evaluated: pair_matches.len(),
        directed_edges: graph.edge_count(),
        ring_clusters_detected,
        flagged_pairs,
    }
}

fn directional_feeding_score(
    stats: Option<&DirectedEdgeStats>,
    min_feeding_discards: u64,
    feed_rate_threshold: f64,
) -> f64 {
    let Some(edge) = stats else {
        return 0.0;
    };
    if edge.discards_to_target < min_feeding_discards || edge.discards_to_target == 0 {
        return 0.0;
    }
    let weighted_feeds =
        2.0 * (edge.isler_tas_fed_to_target as f64) + (edge.discard_pickups_by_target as f64);
    let feed_rate = weighted_feeds / (edge.discards_to_target as f64);
    (feed_rate / feed_rate_threshold).clamp(0.0, 1.0)
}

fn directional_loss_score(
    stats: Option<&DirectedEdgeStats>,
    min_decisive_opposing: u64,
    loss_rate_threshold: f64,
) -> f64 {
    let Some(edge) = stats else {
        return 0.0;
    };
    if edge.decisive_opposing_matches < min_decisive_opposing || edge.decisive_opposing_matches == 0
    {
        return 0.0;
    }
    let loss_rate = (edge.losses_to_target as f64) / (edge.decisive_opposing_matches as f64);
    if loss_rate <= 0.50 {
        return 0.0;
    }
    let span = (loss_rate_threshold - 0.50).max(f64::EPSILON);
    ((loss_rate - 0.50) / span).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CollusionConfig;

    #[allow(clippy::too_many_arguments)]
    fn push_match_pair(
        events: &mut Vec<PairTelemetryEvent>,
        match_id: Uuid,
        now: DateTime<Utc>,
        a: Uuid,
        b: Uuid,
        discards_ab: u32,
        isler_ab: u32,
        pickups_ab: u32,
        a_lost_to_b: bool,
        decisive: bool,
    ) {
        events.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at: now,
            source_account_id: a,
            target_account_id: b,
            discards_to_target: discards_ab,
            isler_tas_fed_to_target: isler_ab,
            discard_pickups_by_target: pickups_ab,
            source_lost_to_target: a_lost_to_b,
            decisive_opposing_match: decisive,
        });
        events.push(PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id,
            table_kind: "ranked".to_owned(),
            played_at: now,
            source_account_id: b,
            target_account_id: a,
            discards_to_target: 0,
            isler_tas_fed_to_target: 0,
            discard_pickups_by_target: 0,
            source_lost_to_target: decisive && !a_lost_to_b,
            decisive_opposing_match: decisive,
        });
    }

    #[test]
    fn flags_classic_collusion_pair_with_co_seating_feeding_and_one_sided_losses() {
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut events = Vec::new();

        for _ in 0..6 {
            push_match_pair(&mut events, Uuid::new_v4(), now, a, b, 5, 2, 1, true, true);
        }

        let cfg = AntiCheatSection::default();
        let report = analyze_collusion_graph(&events, &cfg, now);
        assert_eq!(report.accounts_analyzed, 2);
        assert_eq!(report.pairs_evaluated, 1);
        assert_eq!(report.flagged_pairs.len(), 1);
        let flagged = &report.flagged_pairs[0];
        assert_eq!(flagged.pair, AccountPair::canonical(a, b).unwrap());
        assert_eq!(flagged.shared_matches, 6);
        assert_eq!(flagged.co_seating_score, 1.0);
        assert_eq!(flagged.feeding_score, 1.0);
        assert_eq!(flagged.one_sided_loss_score, 1.0);
        assert!((flagged.risk_score - 1.0).abs() < 1e-9);
    }

    #[test]
    fn benign_pair_with_fair_outcomes_and_normal_discards_is_not_flagged() {
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let others: Vec<Uuid> = (0..12).map(|_| Uuid::new_v4()).collect();
        let mut events = Vec::new();

        // a and b share 5 matches out of 25 each (20% co-seating), 50/50 split wins, zero işler taş.
        for i in 0..5 {
            push_match_pair(
                &mut events,
                Uuid::new_v4(),
                now,
                a,
                b,
                4,
                0,
                0,
                i % 2 == 0,
                true,
            );
        }
        for i in 0..20 {
            let opponent = others[i % others.len()];
            push_match_pair(
                &mut events,
                Uuid::new_v4(),
                now,
                a,
                opponent,
                3,
                0,
                0,
                false,
                true,
            );
            push_match_pair(
                &mut events,
                Uuid::new_v4(),
                now,
                b,
                opponent,
                3,
                0,
                0,
                false,
                true,
            );
        }

        let cfg = AntiCheatSection::default();
        let report = analyze_collusion_graph(&events, &cfg, now);
        assert!(report.flagged_pairs.is_empty());
    }

    #[test]
    fn below_min_shared_matches_never_triggers_even_with_heavy_feeding() {
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut events = Vec::new();

        for _ in 0..4 {
            push_match_pair(&mut events, Uuid::new_v4(), now, a, b, 10, 5, 5, true, true);
        }

        let cfg = AntiCheatSection::default(); // min_shared_matches = 5
        let report = analyze_collusion_graph(&events, &cfg, now);
        assert!(report.flagged_pairs.is_empty());
    }

    #[test]
    fn three_account_petgraph_ring_receives_ring_cluster_boost() {
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let mut events = Vec::new();

        // Each pair in triangle A -> B -> C -> A has:
        // - 5 shared matches (out of 10 each -> co_seating = 0.5 / 0.4 = 1.0)
        // - 100% directional loss in cycle (one_sided_loss = 1.0)
        // - moderate feeding: 20 discards, 1 işler taş + 1 pickup = 3/20 = 0.15 => 0.15 / 0.25 = 0.60
        // Base risk with default weights (0.35, 0.40, 0.25):
        // 0.35*1.0 + 0.40*0.60 + 0.25*1.0 = 0.35 + 0.24 + 0.25 = 0.84 (< 0.85 alone!)
        // With ring_cluster_boost (+0.10): 0.94 >= 0.85 -> flagged as a 3-node collusion ring!
        for (src, dst) in [(a, b), (b, c), (c, a)] {
            for _ in 0..5 {
                let mid = Uuid::new_v4();
                // 4 discards per match * 5 = 20 discards; add 1 işler taş in first match and 1 pickup in second
                push_match_pair(&mut events, mid, now, src, dst, 4, 0, 0, true, true);
            }
        }
        // Inject 1 işler taş and 1 pickup on each directed edge (total weighted = 3 over 20 discards = 0.15).
        for (src, dst) in [(a, b), (b, c), (c, a)] {
            if let Some(ev) = events
                .iter_mut()
                .find(|e| e.source_account_id == src && e.target_account_id == dst)
            {
                ev.isler_tas_fed_to_target = 1;
                ev.discard_pickups_by_target = 1;
            }
        }

        // First verify with ring_cluster_boost = 0.0 -> base_risk 0.84 does NOT exceed 0.85.
        let mut no_boost_cfg = AntiCheatSection::default();
        no_boost_cfg.collusion.ring_cluster_boost = 0.0;
        let report_no_boost = analyze_collusion_graph(&events, &no_boost_cfg, now);
        assert!(report_no_boost.flagged_pairs.is_empty());

        // Now with default ring_cluster_boost = 0.10 -> petgraph detects the 3-node ring and flags all 3 pairs!
        let default_cfg = AntiCheatSection::default();
        let report_with_boost = analyze_collusion_graph(&events, &default_cfg, now);
        assert!(report_with_boost.ring_clusters_detected >= 1);
        assert_eq!(report_with_boost.flagged_pairs.len(), 3);
        for rec in &report_with_boost.flagged_pairs {
            assert_eq!(rec.cluster_size, 3);
            assert!(rec.risk_score >= 0.93);
        }
    }

    #[test]
    fn custom_config_weights_and_thresholds_control_detection() {
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut events = Vec::new();

        // Only co-seating + zero feeding + balanced wins (50/50).
        for i in 0..6 {
            push_match_pair(
                &mut events,
                Uuid::new_v4(),
                now,
                a,
                b,
                4,
                0,
                0,
                i % 2 == 0,
                true,
            );
        }

        // Default weights give 0.35 * 1.0 = 0.35 (< 0.85) -> not flagged.
        let default_cfg = AntiCheatSection::default();
        assert!(
            analyze_collusion_graph(&events, &default_cfg, now)
                .flagged_pairs
                .is_empty()
        );

        // Custom operator config weighting strictly co-seating flags the pair immediately.
        let custom_cfg = AntiCheatSection {
            collusion_threshold: 0.75,
            collusion: CollusionConfig {
                weight_co_seating: 1.0,
                weight_isler_tas_feeding: 0.0,
                weight_one_sided_loss: 0.0,
                ..CollusionConfig::default()
            },
            ..AntiCheatSection::default()
        };
        let report = analyze_collusion_graph(&events, &custom_cfg, now);
        assert_eq!(report.flagged_pairs.len(), 1);
        assert!((report.flagged_pairs[0].risk_score - 1.0).abs() < 1e-9);
    }
}
