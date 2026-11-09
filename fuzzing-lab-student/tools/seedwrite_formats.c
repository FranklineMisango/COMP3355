/* Write one valid file per libsndfile container/subtype pair.
 *
 * Why this exists: tools/seedgen_sndfile*.py can only emit the formats whose
 * headers are simple enough to hand-build (WAV, RF64, AIFF, CAF, W64). The other
 * dozen containers (MAT4/MAT5/AU/PAF/SVX/NIST/VOC/IRCAM/PVF/XI/HTK/SDS/AVR/WVE)
 * have magic numbers and field layouts that a fuzzer starting from a WAV seed
 * will never synthesise, so those parsers stayed at whatever the fuzz corpus
 * happened to reach. Asking libsndfile itself to write them guarantees the
 * header is valid, and then the python post-processing can mutate the fields we
 * actually care about.
 *
 *   build: see tools/seedwrite_formats.sh
 *   usage: ./seedwrite_formats <out-dir>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "sndfile.h"

#define RATE 44100
#define FRAMES 256

typedef struct
{   const char *label ;
    int         format ;     /* container | subtype, already combined */
    int         channels ;
} CASE ;

static const CASE cases [] =
{
    /* container        subtype                 ch */
    { "au-pcm16",       SF_FORMAT_AU | SF_FORMAT_PCM_16,     1 },
    { "au-pcm24",       SF_FORMAT_AU | SF_FORMAT_PCM_24,     2 },
    { "au-float",       SF_FORMAT_AU | SF_FORMAT_FLOAT,      1 },
    { "au-double",      SF_FORMAT_AU | SF_FORMAT_DOUBLE,     2 },
    { "au-ulaw",        SF_FORMAT_AU | SF_FORMAT_ULAW,       1 },
    { "au-alaw",        SF_FORMAT_AU | SF_FORMAT_ALAW,       2 },
    { "paf-pcm16",      SF_FORMAT_PAF | SF_FORMAT_PCM_16,    1 },
    { "paf-pcm24",      SF_FORMAT_PAF | SF_FORMAT_PCM_24,    2 },
    { "svx-pcm16",      SF_FORMAT_SVX | SF_FORMAT_PCM_16,    1 },
    { "svx-ulaw",       SF_FORMAT_SVX | SF_FORMAT_ULAW,      2 },
    { "nist-pcm16",     SF_FORMAT_NIST | SF_FORMAT_PCM_16,   2 },
    { "voc-pcm16",      SF_FORMAT_VOC | SF_FORMAT_PCM_16,    1 },
    { "voc-ulaw",       SF_FORMAT_VOC | SF_FORMAT_ULAW,      2 },
    { "ircam-pcm16",    SF_FORMAT_IRCAM | SF_FORMAT_PCM_16,  2 },
    { "ircam-float",    SF_FORMAT_IRCAM | SF_FORMAT_FLOAT,   1 },
    { "ircam-ulaw",     SF_FORMAT_IRCAM | SF_FORMAT_ULAW,    2 },
    { "mat4-pcm16",     SF_FORMAT_MAT4 | SF_FORMAT_PCM_16,   1 },
    { "mat4-float",     SF_FORMAT_MAT4 | SF_FORMAT_FLOAT,    2 },
    { "mat4-double",    SF_FORMAT_MAT4 | SF_FORMAT_DOUBLE,   1 },
    { "mat5-pcm16",     SF_FORMAT_MAT5 | SF_FORMAT_PCM_16,   2 },
    { "mat5-float",     SF_FORMAT_MAT5 | SF_FORMAT_FLOAT,    1 },
    { "mat5-double",    SF_FORMAT_MAT5 | SF_FORMAT_DOUBLE,   2 },
    { "pvf-pcm16",      SF_FORMAT_PVF | SF_FORMAT_PCM_16,    1 },
    { "xi-pcm16",       SF_FORMAT_XI | SF_FORMAT_DPCM_16,    1 },
    { "xi-dpcm8",       SF_FORMAT_XI | SF_FORMAT_DPCM_8,     1 },
    { "htk-pcm16",      SF_FORMAT_HTK | SF_FORMAT_PCM_16,    1 },
    { "sds-pcm16",      SF_FORMAT_SDS | SF_FORMAT_PCM_16,    1 },
    { "sds-pcm8",       SF_FORMAT_SDS | SF_FORMAT_PCM_U8,    1 },
    { "avr-pcm16",      SF_FORMAT_AVR | SF_FORMAT_PCM_16,    2 },
    { "avr-pcm8",       SF_FORMAT_AVR | SF_FORMAT_PCM_U8,    1 },
    { "wve-alaw",       SF_FORMAT_WVE | SF_FORMAT_ALAW,      1 },
    { "wavex-pcm16",    SF_FORMAT_WAVEX | SF_FORMAT_PCM_16,  6 },
    { "wavex-float",    SF_FORMAT_WAVEX | SF_FORMAT_FLOAT,   18 },
    { "w64-ulaw",       SF_FORMAT_W64 | SF_FORMAT_ULAW,      1 },
    { "caf-pcm24",      SF_FORMAT_CAF | SF_FORMAT_PCM_24,    2 },
    { "caf-alac16",     SF_FORMAT_CAF | SF_FORMAT_ALAC_16,   2 },
    { "raw-pcm16",      SF_FORMAT_RAW | SF_FORMAT_PCM_16,    1 },
    { "flac-pcm16",     SF_FORMAT_FLAC | SF_FORMAT_PCM_16,   2 },
    { "ogg-vorbis",     SF_FORMAT_OGG | SF_FORMAT_VORBIS,    2 },
    { "mpeg-mp3",       SF_FORMAT_MPEG | SF_FORMAT_MPEG_LAYER_III, 2 },
    { "sd2-pcm16",      SF_FORMAT_SD2 | SF_FORMAT_PCM_16,    1 },
    /* Codec subtypes. Each of these is a separate decoder module (ima_adpcm.c,
     * ms_adpcm.c, g72x.c, gsm610.c, dwvw.c, vox_adpcm.c, nms_adpcm.c, alac.c),
     * so they are branches per container, not per file. */
    { "wav-ima4",       SF_FORMAT_WAV | SF_FORMAT_IMA_ADPCM,  2 },
    { "wav-msadpcm",    SF_FORMAT_WAV | SF_FORMAT_MS_ADPCM,   2 },
    { "wav-gsm610",     SF_FORMAT_WAV | SF_FORMAT_GSM610,     1 },
    { "wav-g721",       SF_FORMAT_WAV | SF_FORMAT_G721_32,    1 },
    { "wav-g723_24",    SF_FORMAT_WAV | SF_FORMAT_G723_24,    1 },
    { "wav-g723_40",    SF_FORMAT_WAV | SF_FORMAT_G723_40,    1 },
    { "wav-dwvw12",     SF_FORMAT_WAV | SF_FORMAT_DWVW_12,    1 },
    { "wav-dwvw16",     SF_FORMAT_WAV | SF_FORMAT_DWVW_16,    1 },
    { "wav-dwvw24",     SF_FORMAT_WAV | SF_FORMAT_DWVW_24,    1 },
    { "wav-dpcm8",      SF_FORMAT_WAV | SF_FORMAT_DPCM_8,     1 },
    { "wav-dpcm16",     SF_FORMAT_WAV | SF_FORMAT_DPCM_16,    1 },
    { "wav-vox",        SF_FORMAT_WAV | SF_FORMAT_VOX_ADPCM,  1 },
    { "wav-nms16",      SF_FORMAT_WAV | SF_FORMAT_NMS_ADPCM_16, 1 },
    { "wav-nms24",      SF_FORMAT_WAV | SF_FORMAT_NMS_ADPCM_24, 2 },
    { "wav-nms32",      SF_FORMAT_WAV | SF_FORMAT_NMS_ADPCM_32, 1 },
    { "wavex-ima4",     SF_FORMAT_WAVEX | SF_FORMAT_IMA_ADPCM, 4 },
    { "wavex-msadpcm",  SF_FORMAT_WAVEX | SF_FORMAT_MS_ADPCM,  2 },
    { "aiff-ima4",      SF_FORMAT_AIFF | SF_FORMAT_IMA_ADPCM,  2 },
    { "aiff-gsm610",    SF_FORMAT_AIFF | SF_FORMAT_GSM610,     1 },
    { "aiff-dwvw12",    SF_FORMAT_AIFF | SF_FORMAT_DWVW_12,    1 },
    { "aiff-dwvw24",    SF_FORMAT_AIFF | SF_FORMAT_DWVW_24,    2 },
    { "aiff-ulaw",      SF_FORMAT_AIFF | SF_FORMAT_ULAW,       1 },
    { "aiff-alaw",      SF_FORMAT_AIFF | SF_FORMAT_ALAW,       2 },
    { "caf-ima4",       SF_FORMAT_CAF | SF_FORMAT_IMA_ADPCM,   2 },
    { "caf-ulaw",       SF_FORMAT_CAF | SF_FORMAT_ULAW,        1 },
    { "caf-alaw",       SF_FORMAT_CAF | SF_FORMAT_ALAW,        2 },
    { "caf-pcm32",      SF_FORMAT_CAF | SF_FORMAT_PCM_32,      2 },
    { "caf-float",      SF_FORMAT_CAF | SF_FORMAT_FLOAT,       2 },
    { "caf-double",     SF_FORMAT_CAF | SF_FORMAT_DOUBLE,      1 },
    { "caf-alac20",     SF_FORMAT_CAF | SF_FORMAT_ALAC_20,     2 },
    { "caf-alac24",     SF_FORMAT_CAF | SF_FORMAT_ALAC_24,     2 },
    { "caf-alac32",     SF_FORMAT_CAF | SF_FORMAT_ALAC_32,     2 },
    { "au-g721",        SF_FORMAT_AU | SF_FORMAT_G721_32,      1 },
    { "au-g723_24",     SF_FORMAT_AU | SF_FORMAT_G723_24,      1 },
    { "au-g723_40",     SF_FORMAT_AU | SF_FORMAT_G723_40,      1 },
    { "w64-ima4",       SF_FORMAT_W64 | SF_FORMAT_IMA_ADPCM,   2 },
    { "w64-msadpcm",    SF_FORMAT_W64 | SF_FORMAT_MS_ADPCM,    2 },
    { "w64-alaw",       SF_FORMAT_W64 | SF_FORMAT_ALAW,        1 },
    { "w64-pcm24",      SF_FORMAT_W64 | SF_FORMAT_PCM_24,      2 },
    { "flac-pcm24",     SF_FORMAT_FLAC | SF_FORMAT_PCM_24,     1 },
    { "ogg-opus",       SF_FORMAT_OGG | SF_FORMAT_OPUS,        2 },
    /* Remaining container x codec cells: RF64 reuses the wavlike codec router,
     * and the PCM widths change the bytewidth/endian branches in pcm.c. */
    { "rf64-pcm24",     SF_FORMAT_RF64 | SF_FORMAT_PCM_24,     2 },
    { "rf64-ima4",      SF_FORMAT_RF64 | SF_FORMAT_IMA_ADPCM,  2 },
    { "rf64-msadpcm",   SF_FORMAT_RF64 | SF_FORMAT_MS_ADPCM,   1 },
    { "rf64-ulaw",      SF_FORMAT_RF64 | SF_FORMAT_ULAW,       1 },
    { "rf64-alaw",      SF_FORMAT_RF64 | SF_FORMAT_ALAW,       2 },
    { "rf64-g721",      SF_FORMAT_RF64 | SF_FORMAT_G721_32,    1 },
    { "rf64-gsm610",    SF_FORMAT_RF64 | SF_FORMAT_GSM610,     1 },
    { "rf64-dwvw16",    SF_FORMAT_RF64 | SF_FORMAT_DWVW_16,    1 },
    { "wav-pcm24",      SF_FORMAT_WAV | SF_FORMAT_PCM_24,      2 },
    { "wav-pcm32",      SF_FORMAT_WAV | SF_FORMAT_PCM_32,      1 },
    { "wav-float",      SF_FORMAT_WAV | SF_FORMAT_FLOAT,       2 },
    { "wav-double",     SF_FORMAT_WAV | SF_FORMAT_DOUBLE,      1 },
    { "wav-ulaw",       SF_FORMAT_WAV | SF_FORMAT_ULAW,        2 },
    { "wav-alaw",       SF_FORMAT_WAV | SF_FORMAT_ALAW,        1 },
    { "aiff-pcm24",     SF_FORMAT_AIFF | SF_FORMAT_PCM_24,     2 },
    { "aiff-pcm32",     SF_FORMAT_AIFF | SF_FORMAT_PCM_32,     1 },
    { "aiff-float",     SF_FORMAT_AIFF | SF_FORMAT_FLOAT,      2 },
    { "aiff-double",    SF_FORMAT_AIFF | SF_FORMAT_DOUBLE,     1 },
    { "au-pcm32",       SF_FORMAT_AU | SF_FORMAT_PCM_32,       2 },
    { "mpeg-l1",        SF_FORMAT_MPEG | SF_FORMAT_MPEG_LAYER_I,  2 },
    { "mpeg-l2",        SF_FORMAT_MPEG | SF_FORMAT_MPEG_LAYER_II, 2 },
    { "mat5-pcm32",     SF_FORMAT_MAT5 | SF_FORMAT_PCM_32,     2 },
    { "mat4-pcm32",     SF_FORMAT_MAT4 | SF_FORMAT_PCM_32,     1 },
    { "voc-pcm8",       SF_FORMAT_VOC | SF_FORMAT_PCM_U8,      1 },
    { "ircam-pcm32",    SF_FORMAT_IRCAM | SF_FORMAT_PCM_32,    2 },
    { "svx-pcm16x2",    SF_FORMAT_SVX | SF_FORMAT_PCM_16,      2 },
} ;

static void
fill (float *buf, int channels, int frames)
{   for (int i = 0 ; i < frames ; i++)
        for (int c = 0 ; c < channels ; c++)
            buf [i * channels + c] = 0.4f * sinf ((float) i * 0.05f + (float) c) ;
} /* fill */

int
main (int argc, char **argv)
{   char path [512] ;
    float buf [FRAMES * 24] ;
    int written = 0, skipped = 0 ;
    /* The sample rate is stored in a different width per format (NIST writes it
     * as text, MAT5 as a uint16, AU as a beat count), so sweep the extremes as
     * well as the common values. */
    static const int rates [] = { 8000, 44100, 96000, 192000 } ;

    if (argc != 2)
    {   fprintf (stderr, "usage: %s <out-dir>\n", argv [0]) ;
        return 2 ;
        } ;

    for (size_t k = 0 ; k < sizeof (cases) / sizeof (cases [0]) ; k++)
    {   const CASE *c = &cases [k] ;

        for (size_t r = 0 ; r < sizeof (rates) / sizeof (rates [0]) ; r++)
        {   SF_INFO info ;
            SNDFILE *sf ;

            memset (&info, 0, sizeof (info)) ;
            info.samplerate = rates [r] ;
            info.channels = c->channels ;
            info.format = c->format ;

            if (! sf_format_check (&info))
            {   if (r == 0)
                    printf ("skip %-14s (format combination refused)\n", c->label) ;
                skipped++ ;
                continue ;
                } ;

            snprintf (path, sizeof (path), "%s/%s-r%d.sd2", argv [1], c->label,
                      rates [r]) ;
            if ((sf = sf_open (path, SFM_WRITE, &info)) == NULL)
            {   printf ("skip %-14s r%-6d (%s)\n", c->label, rates [r],
                        sf_strerror (NULL)) ;
                skipped++ ;
                continue ;
                } ;

            fill (buf, c->channels, FRAMES) ;
            sf_writef_float (sf, buf, FRAMES) ;
            sf_close (sf) ;
            written++ ;
            } ;
        } ;

    printf ("wrote %d file(s), skipped %d\n", written, skipped) ;
    return 0 ;
} /* main */
