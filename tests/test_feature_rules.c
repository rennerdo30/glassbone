// SPDX-License-Identifier: GPL-2.0-only
/*
 * The rules of kernel/nt_feature_rules.h against the features of a real Windows 11 that are in groups. Each line of the file is one kind
 * of case: the feature's own switch, the groups it is in with what comes out for them, and what Windows has for the feature:
 *
 *   <own flags or -> <kind>:<priority>/<state>/<experiment> ... = <priority>/<state>/<experiment> <0: its own, n: from group n> or -
 *
 * cc -O2 -Wall -Wextra -o test_feature_rules test_feature_rules.c && ./test_feature_rules test_feature_rules.expected
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t u32;
#include "../kernel/nt_feature_rules.h"

#define MOST_GROUPS 16

int main(int argc, char **argv)
{
	FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
	unsigned int cases = 0, wrong = 0, priority, state, experiment, from;
	char line[512];

	if (!f) {
		fprintf(stderr, "usage: test_feature_rules <test_feature_rules.expected>\n");
		return 2;
	}
	while (fgets(line, sizeof(line), f)) {
		struct { unsigned int kind; u32 its; } in[MOST_GROUPS];
		char *word = strtok(line, " \n"), *wanted;
		u32 best = !strcmp(word, "-") ? OUT_NOTHING : feature_own((u32)strtoul(word, NULL, 16), 0), want = OUT_NOTHING;
		unsigned int n = 0, i;
		char kept[512];

		snprintf(kept, sizeof(kept), "%s", word);
		while ((word = strtok(NULL, " \n")) && strcmp(word, "=") && n < MOST_GROUPS) {
			snprintf(kept + strlen(kept), sizeof(kept) - strlen(kept), " %s", word);
			if (sscanf(word, "%u:%u/%u/%u", &in[n].kind, &priority, &state, &experiment) == 4)
				in[n].its = COMES_OUT(priority, state, 0, experiment);
			else
				in[n].its = OUT_NOTHING;
			n++;
		}
		for (i = 0; i < n; i++)
			if (in[i].kind == GOES_ALONG)
				best = feature_goes_along(best, in[i].its, i + 1);
		for (i = 0; i < n; i++)
			if (in[i].kind == DEPENDS)
				best = feature_depends(best, in[i].its, i + 1);
		wanted = strtok(NULL, "\n");
		if (wanted && sscanf(wanted, "%u/%u/%u %u", &priority, &state, &experiment, &from) == 4)
			want = COMES_OUT(priority, state, from, experiment);
		cases++;
		if (best != want) {
			printf("FAIL %s: %x, Windows has %x\n", kept, best, want);
			wrong++;
		}
	}
	fclose(f);
	/* A name from the registry and the number that Windows' tools show for it */
	if (feature_plain_id(4080929934U) != 58304633U) {
		printf("FAIL the number of a feature\n");
		wrong++;
	}
	printf("test_feature_rules: %u cases, %u wrong\n", cases, wrong);
	return wrong || !cases;
}
