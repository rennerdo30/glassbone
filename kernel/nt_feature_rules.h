/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * How a switch comes out for a feature that is in groups (see nt_feature.c). tests/test_feature_rules.c has the cases of a real Windows 11.
 */
#ifndef GLASSBONE_NT_FEATURE_RULES_H
#define GLASSBONE_NT_FEATURE_RULES_H

enum { AS_BUILT, OFF, ON };
#define PRIORITY_SECURITY 9U
#define PRIORITY_IMAGE    15U /* a group with it is as good as a member that was built like that */

/* RTL_FEATURE_CONFIGURATION */
#define FLAG_PRIORITY(f)  ((f) & 15U)
#define FLAG_STATE(f)     ((f) >> 4 & 3U)
#define FLAG_EXPERIMENT   0x40U
#define FLAG_SUBSCRIPTION 0x80U

/* Members of a group: they go along with it, or are off when it is off. */
#define GOES_ALONG 1U
#define DEPENDS    2U

/* What comes out, as it is in the table of groups: whether there is something, its state and priority, and the row that it is from */
#define COMES_OUT(priority, state, from, experiment) \
	(1U | (u32)(state) << 1 | (u32)(priority) << 3 | (u32)(from) << 7 | ((experiment) ? 0x800000U : 0U))
#define OUT_NOTHING       (0xffffU << 7)
#define OUT_IS_THERE(o)   ((o) & 1U)
#define OUT_STATE(o)      ((o) >> 1 & 3U)
#define OUT_PRIORITY(o)   ((o) >> 3 & 15U)
#define OUT_FROM(o)       ((o) >> 7 & 0xffffU)
#define OUT_EXPERIMENT(o) ((o) & 0x800000U)

/* The numbers of features are scrambled in the registry. */
static inline u32 feature_plain_id(u32 scrambled)
{
	u32 n = scrambled ^ 0x833EA8FFU;

	n = (n >> 1 | n << 31) ^ 0x8FB23D4FU;
	return (n >> 24 | (n >> 8 & 0xff00U) | (n << 8 & 0xff0000U) | n << 24) ^ 0x74161A4EU;
}

/* Its own switch counts first. */
static inline u32 feature_own(u32 flags, u32 row)
{
	return COMES_OUT(FLAG_PRIORITY(flags), FLAG_STATE(flags), row, flags & FLAG_EXPERIMENT);
}

/*
 * Then each group that it goes along with, @its from the row @from. That replaces what there is so far with a higher priority. With the
 * same one, what a feature was built like gives way, and otherwise "off" wins.
 */
static inline u32 feature_goes_along(u32 best, u32 its, u32 from)
{
	const u32 priority = OUT_PRIORITY(its) == PRIORITY_IMAGE ? 0 : OUT_PRIORITY(its);

	if (!OUT_IS_THERE(its))
		return best;
	if (OUT_IS_THERE(best)) {
		if (priority < OUT_PRIORITY(best))
			return best;
		if (priority == OUT_PRIORITY(best) && (OUT_STATE(its) == OUT_STATE(best) || OUT_STATE(its) == AS_BUILT ||
						       (priority && OUT_STATE(best) == OFF)))
			return best;
	}
	return COMES_OUT(priority, OUT_STATE(its), from, OUT_EXPERIMENT(its));
}

/* Whether programs hear that somebody wants to know when it is used. A security switch does not tell. */
static inline int feature_tells_subscription(u32 flags)
{
	return FLAG_PRIORITY(flags) != PRIORITY_SECURITY;
}

/* At last each group that it depends on: that turns off what there is. */
static inline u32 feature_depends(u32 best, u32 its, u32 from)
{
	if (!OUT_IS_THERE(its) || OUT_STATE(its) != OFF || !OUT_IS_THERE(best) ||
	    (OUT_STATE(best) == OFF && OUT_PRIORITY(best) > OUT_PRIORITY(its)))
		return best;
	return COMES_OUT(OUT_PRIORITY(its), OFF, from, OUT_EXPERIMENT(its));
}

#endif /* GLASSBONE_NT_FEATURE_RULES_H */
