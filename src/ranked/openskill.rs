//! Deterministic, zero-unsafe Plackett-Luce OpenSkill rating engine.
//!
//! Implements the Weng & Lin (2011) Bayesian Plackett-Luce approximation used by OpenSkill for
//! both 4-player Solo (`Tekli`) and 2v2 Partnership (`Ortili`) Okey ladders, with full support
//! for tied ranks (such as Klasik Okey's 1 winner + 3 tied losers or stock-exhaustion draws).
//!
//! Strictly pure game skill — no betting, chips, or virtual currency exist anywhere in this model.

use serde::{Deserialize, Serialize};

/// Default prior mean skill (`mu`) for an unranked player (`25.0`).
pub const DEFAULT_MU: f64 = 25.0;

/// Default prior skill uncertainty (`sigma`) for an unranked player (`25.0 / 3.0`).
pub const DEFAULT_SIGMA: f64 = 25.0 / 3.0;

/// Default performance variance scale (`beta = DEFAULT_SIGMA / 2.0`).
pub const DEFAULT_BETA: f64 = DEFAULT_SIGMA / 2.0;

/// Default numerical variance retention floor (`kappa`) preventing zero or negative variance.
pub const DEFAULT_KAPPA: f64 = 1e-4;

/// Default conservative skill multiplier (`z = 3.0`, so `ordinal = mu - 3 * sigma`).
pub const DEFAULT_Z: f64 = 3.0;

/// Base display MMR corresponding to an ordinal of `0.0` (a fresh default player).
pub const DISPLAY_MMR_BASE: f64 = 1000.0;

/// Display MMR points per unit of conservative ordinal (`1000 + ordinal * 40`).
pub const DISPLAY_MMR_SCALE: f64 = 40.0;

/// Tunable hyperparameters for the Plackett-Luce OpenSkill update.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct OpenSkillConfig {
    /// Performance standard deviation (`beta`); larger values treat outcomes as noisier.
    pub beta: f64,
    /// Lower bound on variance multiplier so `sigma` never collapses to zero or NaN.
    pub kappa: f64,
    /// Conservative rating multiplier used for [`SkillRating::ordinal_with_z`].
    pub z: f64,
}

impl Default for OpenSkillConfig {
    fn default() -> Self {
        Self {
            beta: DEFAULT_BETA,
            kappa: DEFAULT_KAPPA,
            z: DEFAULT_Z,
        }
    }
}

/// Bayesian Gaussian skill estimate `(mu, sigma)` for a single player on a single ranked ladder.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SkillRating {
    /// Estimated mean skill (`mu`, default `25.0`).
    pub mu: f64,
    /// Estimated skill uncertainty (`sigma`, default `25.0 / 3.0`).
    pub sigma: f64,
}

impl Default for SkillRating {
    fn default() -> Self {
        Self {
            mu: DEFAULT_MU,
            sigma: DEFAULT_SIGMA,
        }
    }
}

impl SkillRating {
    /// Constructs a new [`SkillRating`], clamping non-finite or non-positive `sigma` safely.
    pub fn new(mu: f64, sigma: f64) -> Self {
        let safe_mu = if mu.is_finite() { mu } else { DEFAULT_MU };
        let safe_sigma = if sigma.is_finite() && sigma > DEFAULT_KAPPA {
            sigma
        } else {
            DEFAULT_KAPPA
        };
        Self {
            mu: safe_mu,
            sigma: safe_sigma,
        }
    }

    /// Returns the default unranked skill estimate (`mu = 25.0`, `sigma = 25.0 / 3.0`).
    pub const fn default_rating() -> Self {
        Self {
            mu: DEFAULT_MU,
            sigma: DEFAULT_SIGMA,
        }
    }

    /// Returns the conservative ordinal (`mu - 3.0 * sigma`).
    ///
    /// A brand-new default player starts at `ordinal == 0.0`.
    pub fn ordinal(&self) -> f64 {
        self.ordinal_with_z(DEFAULT_Z)
    }

    /// Returns the conservative ordinal (`mu - z * sigma`) for a custom `z`.
    pub fn ordinal_with_z(&self, z: f64) -> f64 {
        self.mu - z * self.sigma
    }

    /// Returns the integer display MMR (`round(1000 + ordinal * 40)`).
    ///
    /// A brand-new default player starts at `1000`.
    pub fn display_mmr(&self) -> i32 {
        (DISPLAY_MMR_BASE + self.ordinal() * DISPLAY_MMR_SCALE).round() as i32
    }

    /// Combines a slice of teammate ratings into a per-player-scaled composite rating
    /// (mean `mu`, root-mean-square `sigma`) suitable for duo matchmaking proximity checks.
    pub fn combine_for_matchmaking(members: &[SkillRating]) -> Self {
        if members.is_empty() {
            return Self::default();
        }
        let n = members.len() as f64;
        let mean_mu = members.iter().map(|r| r.mu).sum::<f64>() / n;
        let mean_var = members.iter().map(|r| r.sigma * r.sigma).sum::<f64>() / n;
        Self::new(mean_mu, mean_var.sqrt())
    }
}

/// Computes competition ranks (1-indexed, lower is better) from higher-is-better integer scores.
///
/// Tied scores receive identical rank numbers (e.g. scores `[2, -2, -2, -2]` -> ranks `[1, 2, 2, 2]`,
/// and `[10, 10, 0, -5]` -> `[1, 1, 3, 4]`).
pub fn ranks_from_scores(scores: &[i32]) -> Vec<usize> {
    scores
        .iter()
        .map(|&score| 1 + scores.iter().filter(|&&other| other > score).count())
        .collect()
}

/// Updates OpenSkill ratings for all players across `teams` given each team's finishing `ranks`
/// (lower rank number = better placement; identical rank numbers represent a tie).
///
/// Supports arbitrary team configurations, including:
/// - 4-player Solo: `[[p0], [p1], [p2], [p3]]` with 4 ranks (including ties such as `[1, 2, 2, 2]`)
/// - 2v2 Partnership: `[[a0, a1], [b0, b1]]` with 2 ranks (`[1, 2]`, `[2, 1]`, or `[1, 1]`)
///
/// Uses [`OpenSkillConfig::default()`].
pub fn rate_teams(teams: &[Vec<SkillRating>], ranks: &[usize]) -> Vec<Vec<SkillRating>> {
    rate_teams_with_config(teams, ranks, &OpenSkillConfig::default())
}

/// Configurable variant of [`rate_teams`] using an explicit [`OpenSkillConfig`].
///
/// If `teams.len() != ranks.len()` or fewer than 2 non-empty teams are supplied, returns the
/// input ratings unchanged without panicking.
pub fn rate_teams_with_config(
    teams: &[Vec<SkillRating>],
    ranks: &[usize],
    config: &OpenSkillConfig,
) -> Vec<Vec<SkillRating>> {
    if teams.len() != ranks.len() || teams.len() < 2 || teams.iter().any(Vec::is_empty) {
        return teams.to_vec();
    }

    let beta_sq = config.beta * config.beta;
    let kappa = config.kappa.clamp(1e-9, 0.999_999);

    let team_mus: Vec<f64> = teams
        .iter()
        .map(|team| team.iter().map(|p| p.mu).sum::<f64>())
        .collect();
    let team_sigma_sqs: Vec<f64> = teams
        .iter()
        .map(|team| {
            team.iter()
                .map(|p| {
                    let s = p.sigma.max(kappa);
                    s * s
                })
                .sum::<f64>()
        })
        .collect();

    // Scaling factor c = sqrt(sum_i (sigma_sq_i + beta^2)).
    let c_sq: f64 = team_sigma_sqs.iter().map(|&var| var + beta_sq).sum();
    let c = c_sq.sqrt();
    if !c.is_finite() || c <= 0.0 {
        return teams.to_vec();
    }

    // Shift exponents by max(mu_i / c) to prevent f64 overflow on extreme ratings while keeping
    // all probability ratios exp(mu_i / c) / sum_q exp(mu_r / c) mathematically exact.
    let scaled_mus: Vec<f64> = team_mus.iter().map(|&mu| mu / c).collect();
    let max_scaled = scaled_mus.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let exp_strengths: Vec<f64> = scaled_mus.iter().map(|&x| (x - max_scaled).exp()).collect();

    // For each team q:
    //   sum_q = sum_{r : rank_r >= rank_q} exp_strength[r]
    //   tie_count_q = count_{r : rank_r == rank_q}
    let sum_q: Vec<f64> = ranks
        .iter()
        .map(|&rank_q| {
            ranks
                .iter()
                .enumerate()
                .filter(|&(_, &rank_r)| rank_r >= rank_q)
                .map(|(r, _)| exp_strengths[r])
                .sum::<f64>()
        })
        .collect();
    let tie_counts: Vec<f64> = ranks
        .iter()
        .map(|&rank_q| ranks.iter().filter(|&&rank_r| rank_r == rank_q).count() as f64)
        .collect();

    let mut updated_teams = Vec::with_capacity(teams.len());

    for (i, team) in teams.iter().enumerate() {
        let rank_i = ranks[i];
        let team_var = team_sigma_sqs[i];
        let mut omega_raw = 0.0_f64;
        let mut delta_raw = 0.0_f64;

        for (q, &rank_q) in ranks.iter().enumerate() {
            if rank_q > rank_i {
                continue;
            }
            let denom = sum_q[q];
            if denom <= 0.0 || !denom.is_finite() {
                continue;
            }
            let p_iq = exp_strengths[i] / denom;
            let inv_a_q = 1.0 / tie_counts[q];

            if q == i {
                omega_raw += (1.0 - p_iq) * inv_a_q;
            } else {
                omega_raw += -p_iq * inv_a_q;
            }
            delta_raw += (p_iq * (1.0 - p_iq)) * inv_a_q;
        }

        let gamma_i = team_var.sqrt() / c;
        let omega_i = omega_raw * (team_var / c);
        let delta_i = delta_raw * gamma_i * (team_var / c_sq);

        let mut updated_team = Vec::with_capacity(team.len());
        for player in team {
            let player_sigma = player.sigma.max(kappa);
            let player_var = player_sigma * player_sigma;
            let share = player_var / team_var;

            let new_mu = player.mu + share * omega_i;
            let variance_retention = (1.0 - share * delta_i).max(kappa);
            let new_sigma = (player_var * variance_retention).sqrt().max(kappa);

            updated_team.push(SkillRating::new(new_mu, new_sigma));
        }
        updated_teams.push(updated_team);
    }

    updated_teams
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(a: f64, b: f64, eps: f64) -> bool {
        (a - b).abs() <= eps
    }

    #[test]
    fn default_rating_ordinal_and_display_mmr() {
        let r = SkillRating::default();
        assert!(approx_eq(r.mu, 25.0, 1e-12));
        assert!(approx_eq(r.sigma, 25.0 / 3.0, 1e-12));
        assert!(approx_eq(r.ordinal(), 0.0, 1e-12));
        assert_eq!(r.display_mmr(), 1000);

        let stronger = SkillRating::new(35.0, 5.0);
        assert!(approx_eq(stronger.ordinal(), 20.0, 1e-12));
        assert_eq!(stronger.display_mmr(), 1800);
    }

    #[test]
    fn solo_four_player_strict_ranking_and_conservation() {
        let r = SkillRating::default();
        let teams = vec![vec![r], vec![r], vec![r], vec![r]];
        let updated = rate_teams(&teams, &[1, 2, 3, 4]);

        let mus: Vec<f64> = updated.iter().map(|t| t[0].mu).collect();
        let sigmas: Vec<f64> = updated.iter().map(|t| t[0].sigma).collect();

        // Strictly ordered by finishing rank.
        assert!(mus[0] > mus[1]);
        assert!(mus[1] > mus[2]);
        assert!(mus[2] > mus[3]);
        // Winner strictly gains mu; last place strictly loses mu.
        assert!(mus[0] > r.mu);
        assert!(mus[3] < r.mu);
        // Zero-sum mean shift across equal starting ratings.
        let total_delta: f64 = mus.iter().map(|&m| m - r.mu).sum();
        assert!(approx_eq(total_delta, 0.0, 1e-9));
        // Uncertainty strictly decreases for every participant.
        for s in sigmas {
            assert!(s < r.sigma && s > 0.0);
        }
    }

    #[test]
    fn solo_classic_one_winner_three_tied_losers_is_symmetric() {
        let r = SkillRating::default();
        let teams = vec![vec![r], vec![r], vec![r], vec![r]];
        let ranks = ranks_from_scores(&[2, -2, -2, -2]);
        assert_eq!(ranks, vec![1, 2, 2, 2]);

        let updated = rate_teams(&teams, &ranks);
        let winner = updated[0][0];
        let loser_1 = updated[1][0];
        let loser_2 = updated[2][0];
        let loser_3 = updated[3][0];

        assert!(winner.mu > r.mu);
        assert!(loser_1.mu < r.mu);
        assert!(approx_eq(loser_1.mu, loser_2.mu, 1e-12));
        assert!(approx_eq(loser_2.mu, loser_3.mu, 1e-12));
        assert!(approx_eq(loser_1.sigma, loser_2.sigma, 1e-12));
        assert!(approx_eq(loser_2.sigma, loser_3.sigma, 1e-12));

        // Winner gain equals exact sum of the three losers' losses.
        let sum_delta = (winner.mu - r.mu) + 3.0 * (loser_1.mu - r.mu);
        assert!(approx_eq(sum_delta, 0.0, 1e-9));

        // Every seat's sigma strictly decreases.
        for team in &updated {
            assert!(team[0].sigma < r.sigma);
        }
    }

    #[test]
    fn partnership_2v2_win_loss_symmetry_and_sigma_shrinkage() {
        let r = SkillRating::default();
        let teams = vec![vec![r, r], vec![r, r]];
        let updated = rate_teams(&teams, &[1, 2]);

        let a0 = updated[0][0];
        let a1 = updated[0][1];
        let b0 = updated[1][0];
        let b1 = updated[1][1];

        // Partners with identical starting ratings receive identical updates.
        assert!(approx_eq(a0.mu, a1.mu, 1e-12));
        assert!(approx_eq(b0.mu, b1.mu, 1e-12));
        assert!(approx_eq(a0.sigma, a1.sigma, 1e-12));
        assert!(approx_eq(b0.sigma, b1.sigma, 1e-12));

        // Winners strictly gain mu, losers strictly lose mu by exact opposite amount.
        assert!(a0.mu > r.mu);
        assert!(b0.mu < r.mu);
        assert!(approx_eq(a0.mu - r.mu, -(b0.mu - r.mu), 1e-12));
        assert!(a0.sigma < r.sigma);
        assert!(b0.sigma < r.sigma);
        assert!(approx_eq(a0.sigma, b0.sigma, 1e-12));

        // Swapping team order yields exact mirrored results.
        let swapped = rate_teams(&teams, &[2, 1]);
        assert!(approx_eq(swapped[0][0].mu, b0.mu, 1e-12));
        assert!(approx_eq(swapped[1][0].mu, a0.mu, 1e-12));
    }

    #[test]
    fn partnership_unequal_partner_sigmas_share_update_proportionally() {
        let veteran = SkillRating::new(30.0, 3.0);
        let rookie = SkillRating::new(20.0, 8.0);
        let opp = SkillRating::default();

        let updated = rate_teams(&[vec![veteran, rookie], vec![opp, opp]], &[1, 2]);
        let vet_gain = updated[0][0].mu - veteran.mu;
        let rookie_gain = updated[0][1].mu - rookie.mu;

        assert!(vet_gain > 0.0);
        assert!(rookie_gain > 0.0);
        assert!(
            rookie_gain > vet_gain,
            "higher-uncertainty partner must move more than veteran partner"
        );
        // Ratio of mu shifts equals exact ratio of variances (sigma^2).
        let expected_ratio = (rookie.sigma * rookie.sigma) / (veteran.sigma * veteran.sigma);
        assert!(approx_eq(rookie_gain / vet_gain, expected_ratio, 1e-9));
    }

    #[test]
    fn upset_shifts_ratings_more_than_expected_win() {
        let strong = SkillRating::new(38.0, 5.0);
        let weak = SkillRating::new(14.0, 5.0);

        let expected_outcome = rate_teams(&[vec![strong], vec![weak]], &[1, 2]);
        let upset_outcome = rate_teams(&[vec![strong], vec![weak]], &[2, 1]);

        let expected_gain = expected_outcome[0][0].mu - strong.mu;
        let upset_gain = upset_outcome[1][0].mu - weak.mu;
        let expected_loss = weak.mu - expected_outcome[1][0].mu;
        let upset_loss = strong.mu - upset_outcome[0][0].mu;

        assert!(expected_gain > 0.0);
        assert!(upset_gain > expected_gain * 2.0);
        assert!(upset_loss > expected_loss * 2.0);
    }

    #[test]
    fn draw_leaves_equal_teams_mu_unchanged_but_shrinks_sigma_and_penalizes_favorite() {
        let eq = SkillRating::default();
        let draw_eq = rate_teams(&[vec![eq, eq], vec![eq, eq]], &[1, 1]);
        assert!(approx_eq(draw_eq[0][0].mu, eq.mu, 1e-12));
        assert!(approx_eq(draw_eq[1][0].mu, eq.mu, 1e-12));
        assert!(draw_eq[0][0].sigma < eq.sigma);
        assert!(draw_eq[1][0].sigma < eq.sigma);

        let fav = SkillRating::new(35.0, 5.0);
        let dog = SkillRating::new(15.0, 5.0);
        let draw_unequal = rate_teams(&[vec![fav], vec![dog]], &[1, 1]);
        assert!(
            draw_unequal[0][0].mu < fav.mu,
            "favorite should lose mu when held to a draw"
        );
        assert!(
            draw_unequal[1][0].mu > dog.mu,
            "underdog should gain mu when holding a favorite to a draw"
        );
        assert!(draw_unequal[0][0].sigma < fav.sigma);
        assert!(draw_unequal[1][0].sigma < dog.sigma);
    }

    #[test]
    fn extreme_ratings_remain_numerically_stable_and_finite() {
        let extreme_high = SkillRating::new(5000.0, 1.0);
        let extreme_low = SkillRating::new(-5000.0, 1.0);
        let updated = rate_teams(&[vec![extreme_high], vec![extreme_low]], &[2, 1]);
        for team in updated {
            for p in team {
                assert!(p.mu.is_finite());
                assert!(p.sigma.is_finite() && p.sigma > 0.0);
            }
        }
    }
}
