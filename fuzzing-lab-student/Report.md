1. Why 4h–8h Coverage Campaigns Barely Move Your Rank

From the live /api/ranking, /api/my-score, and /api/hall-of-fame/<target> data:

Your current rank is 30 / 125 (final = 134.92), vs. #1 u3666823 (190.95) and #10 bosco86 (154.6).
All 10 targets are nearly coverage-saturated in the class baseline:
Target	Your Coverage	#1 Coverage	Your memory_errors	Your bugs	#1 bugs	Max Coverage Gain Left (0.6 × Δ%)
cjson	44.76% (393/878)	44.99% (395)	0	0	0	+0.13 pts
giflib	8.04% (258/3207)	8.04% (258)	0	0	0	+0.00 pts
libjpeg-turbo	3.97% (2258/56834)	4.77% (2711)	0	0	0	+0.48 pts
libsndfile	26.94% (3359/12468)	29.48% (3691)	69	0	30 (aaachuck, 26.15%)	+1.52 pts (+ uniqueness)
libvpx	18.64% (7760/41637)	19.55% (8142)	0	0	0	+0.55 pts
libwebp	35.38% (7297/20622)	35.47% (7314)	0	0	0	+0.05 pts
mpg123	13.75% (1703/12383)	14.44% (1788)	0	0	0	+0.41 pts
muparser	17.93% (2122/11834)	18.02% (2149)	17	0	40 (u3666823)	+0.05 pts
pugixml	15.89% (803/5054)	16.11% (814)	0	0	0	+0.13 pts
tinyxml2	39.56% (400/1011)	39.86% (403)	0	0	0	+0.18 pts
Even matching #1's coverage on every single target only adds ~3.5 points total (134.92 → ~138.4). new_coverage (1.0×) resets every 6 hours into the class baseline, and uniqueness (1.5×) only pays for branches nobody else out of 125 students has hit.
The +56-point gap is confirmed bugs (+10 each):
On muparser, #2 achal has the exact same memory_errors: 17 as you and 18.01% coverage, yet scores 30.81 vs your 10.76 because they have bugs: 20.0 (2 confirmed bugs). #1 u3666823 has bugs: 40.0.
On libsndfile, #1 aaachuck has lower coverage (26.15%) and fewer candidates (39) than your 69, yet scores 45.69 vs your 16.16 because of bugs: 30.0.
Per README.md and metrics.md, sanitizer findings (memory_errors) score 0 points until you examine them and email the root cause + reproducer seed to the tutors.
2. Script & Pipeline Bugs Hurting Your Hetzner Campaigns

None of the 7 heavy targets were submitted on Dec 4

All Dec 4 submissions on the server (8156, 8158, 8159, 8160, 8163, 8219) were only cjson, pugixml, and tinyxml2 (which are already at 99% of class best). pugixml (981 seeds) was uploaded 3× identically because obscure_campaign.sh passes 1 (submit) to smart_campaign.sh and then calls submit_slug again immediately after.
Meanwhile, giflib and libjpeg-turbo haven't had a submission since Nov 21, libsndfile since Nov 23, muparser since Nov 24, libvpx/mpg123 since Nov 10, and libwebp since Nov 6. In hetzner_campaign.sh, --submit is off by default and errors are swallowed with || true.

libsndfile merge drops most of your corpora & build_ubsan fails

cloud_fuzz.sh (do_merge) only looks in work/libsndfile/cloud/libfuzzer and non-existent fmt5/fmt4/fmt3/fmt/meta4 directories, completely ignoring corpus-alt (7,244 files), corpus-hunt (8,657 files), local_runs/new_submission (915 files), and gen* (~900 files).
Running sndfile_fuzzer -merge=1 directly shows your current submission/ only has 242 files / 566 edges, whereas local_runs/new_submission has 911 files / 1,912 edges, and merging all local libsndfile corpora yields 1,493 files / 2,165 edges.
cloud_fuzz.sh (build_ubsan) hardcodes -lFLAC -lmp3lame -lmpg123 -lvorbisenc -lvorbis -logg -lopus -lm, which aren't installed (and upstream ossfuzz.sh builds without them). So build/libsndfile/ubsan/ is empty and --bugs silently skips libsndfile.

libwebp fails to launch (Permission denied)

targets/libwebp/manifest.json uses enc_dec_fuzzer@EncArbitraryDec.EncDecTest, where enc_dec_fuzzer@EncArbitraryDec.EncDecTest is a wrapper script that chmod +xs the 0644 binary enc_dec_fuzzer and invokes --fuzz=EncArbitraryDec.EncDecTest.
Both cloud_fuzz.sh and hetzner_campaign.sh strip @... (entry%%@*) and execute build/libwebp/libfuzzer/enc_dec_fuzzer directly → Permission denied (masked by || true).

Stale merges and broken/truncated submission/ directories

muparser: work/muparser/cloud/min has 3,109 files (13 MB), but work/muparser/submission/ has 0 files. (You already added pack_muparser.sh, which hasn't populated submission/ yet.)
libjpeg-turbo: work/libjpeg-turbo/cloud/min has 746 unique files (332 KB total), yet work/libjpeg-turbo/submission/ stopped at 349 files (<= 157 bytes).
mpg123: work/mpg123/cloud/libfuzzer merges to 233 files (757 edges), while work/mpg123/cloud/min and submission/ still have only 28 files from an earlier run.
libvpx: work/libvpx/cloud/libfuzzer (3,557 files, updated 16:29) has not been merged/packed into cloud/min / submission/ (still 148 files from 11:07).

Bug-hunting & triage blind spots

Running c_api_fuzzer (ASan-only) over all 8,410 local muparser seeds produced 0 ASan hits, while build/muparser/ubsan/c_api_fuzzer stopped on 3 UBSan locations (muParserInt.h:52:49, muParserInt.cpp:47:77, muParserInt.cpp:49:77) because UBSAN_OPTIONS used halt_on_error=1.
triage_bugs.py classifies all UBSan hits as "noise" and its regex (runtime error: ([A-Za-z0-9 _-]+)) truncates numeric values (e.g., [2] for 2.41785e+24), whereas the lab evaluator counts confirmed defects (including UBSan/integer-overflow bugs if genuine and well-explained, as seen on muparser).
work/giflib/cloud/crashes/ has 201 oom-* files — dgif_target is hitting FLAB_RSS_MB/FLAB_MALLOC_MB on large GIF dimensions instead of exploring deeper parsing branches.
build_afl() in cloud_fuzz.sh hardcodes libsndfile paths, so cloud_fuzz.sh run <slug> afl does not work generically for libjpeg-turbo or other targets.
3. Recommended Next Steps (Highest ROI First)

Claim your existing bug candidates (+10 to +40+ points potential):

Log in to https://comp3355-fuzzing.lantern.cool/ and open My report for libsndfile (69 candidates) and muparser (17 candidates) to see the exact sanitizer stacks and triggering seeds the evaluator already flagged.
Verify each distinct ASan/UBSan bug against source-repos/, write up root cause + reproducer using bug_report_TEMPLATE.md, and email the tutors.
Fix build_ubsan() in cloud_fuzz.sh (remove -lFLAC -lmp3lame -lmpg123 -lvorbisenc -lvorbis -logg -lopus) and hunt libsndfile (plus libvpx, libjpeg-turbo, mpg123) with ASan-only and ASan+UBSan (halt_on_error=0) so UBSan doesn't mask ASan bugs.

Stop spending Hetzner time on saturated targets (cjson, pugixml, tinyxml2, giflib):

Combined, reaching #1 on all four only yields +0.44 points.

Merge, pack, and submit the corpora you already generated on disk:

libsndfile: Merge work/libsndfile/cloud/libfuzzer, corpus-alt, corpus-hunt, local_runs/new_submission, and gen* (already 1,493 files / 2,165 edges vs 242 / 566 submitted), pack with pack_submission.sh, and submit. Also check the website's class Coverage map on libsndfile — someone in class hit 29.48% + 5.23% uniqueness, meaning there is a red (uncovered) file/format parser worth targeting directly.
libjpeg-turbo: Re-pack all 746 seeds in work/libjpeg-turbo/cloud/min with pack_submission.sh and submit. Note cjpeg.cc takes BMP/TGA/GIF/PPM inputs (not JPEGs) — check the class coverage map for uncovered input readers/color conversions.
libvpx & mpg123: Merge the newer work/<slug>/cloud/libfuzzer corpora (3,557 and 839 files), pack, and submit; for libvpx, supply -dict=targets/libvpx/oss-fuzz/vpx_dec_fuzzer.dict or target VP9 encoder config header combinations (vpx_enc_fuzzer.cc).
muparser: Run pack_muparser.sh if cloud/min has uncovered branches to submit