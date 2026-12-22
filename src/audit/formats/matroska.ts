import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  maxDims,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, unaccountedFinding } from '../coverage.js';
import type { CoverageInterval } from '../coverage.js';

// MKV / WebM audit + scrub plan. Same EBML container, DocType says
// which name it goes by. Screen recordings live here, and so does
// the stuff they leak: title, muxing/writing app (your encoder,
// version included), recording date, segment uuid, track names
// ("nocoe's mic"), tags (artist/comment/location...), attachments
// (cover art, sometimes a whole file), chapter names.
//
// Scrub does not rebuild the file. Cues and SeekHead hold absolute
// offsets into it, so moving bytes would break seeking. Instead
// metadata elements get replaced in place by a Void element of the
// exact same length, payload zeroed. Void is legal anywhere, every
// demuxer skips it, offsets never move, cluster bytes never change.
// TrackUID is mandatory so it stays an element, value zeroed.
// CRC-32 elements covering a spot we touched get voided too (a
// stale crc would make strict players reject the file), crcs over
// untouched scopes (SeekHead) stay valid and stay put.
//
// Unknown-size Segment/Cluster is the normal live-recording shape,
// handled by walking children until an element that cant be a child
// shows up. A size that lies into its siblings, or garbage inside a
// cluster where stash and frames cant be told apart: scrub refuses
// instead of guessing. Truncated tail (recording cut off) still
// scrubs, the metadata before it is locatable either way.

const ID = {
  EBML: 0x1a45dfa3, DocType: 0x4282,
  Segment: 0x18538067, SeekHead: 0x114d9b74, Info: 0x1549a966,
  Tracks: 0x1654ae6b, TrackEntry: 0xae, Cluster: 0x1f43b675,
  Cues: 0x1c53bb6b, Attachments: 0x1941a469, Chapters: 0x1043a770,
  Tags: 0x1254c367, Void: 0xec, Crc: 0xbf,
  SegmentUUID: 0x73a4, SegmentFilename: 0x7384, PrevUUID: 0x3cb923,
  PrevFilename: 0x3c83ab, NextUUID: 0x3eb923, NextFilename: 0x3e83bb,
  SegmentFamily: 0x4444, DateUTC: 0x4461, Title: 0x7ba9,
  MuxingApp: 0x4d80, WritingApp: 0x5741,
  TrackUID: 0x73c5, TrackType: 0x83, Name: 0x536e, CodecName: 0x258688,
  CodecSettings: 0x3a9697, CodecInfoURL: 0x3b4040,
  CodecDownloadURL: 0x26b240, AttachmentLink: 0x7446,
  PixelWidth: 0xb0, PixelHeight: 0xba, DisplayWidth: 0x54b0,
  DisplayHeight: 0x54ba, ContentEncryption: 0x5035,
  ContentCompression: 0x5034,
  SimpleBlock: 0xa3, Block: 0xa1,
  FileDescription: 0x467e, FileName: 0x466e, FileMimeType: 0x4660,
  FileData: 0x465c, AttachedFile: 0x61a7,
  ChapString: 0x85, ChapterStringUID: 0x5654,
  SimpleTag: 0x67c8, TagName: 0x45a3, TagString: 0x4487,
  TagBinary: 0x4485,
} as const;

// id -> name, plus children-context for master elements.
const ELEMENTS: Record<number, { name: string; ctx?: string }> = {
  0x1a45dfa3: { name: 'EBML', ctx: 'ebml' },
  0x4286: { name: 'EBMLVersion' }, 0x42f7: { name: 'EBMLReadVersion' },
  0x42f2: { name: 'EBMLMaxIDLength' }, 0x42f3: { name: 'EBMLMaxSizeLength' },
  0x4282: { name: 'DocType' }, 0x4287: { name: 'DocTypeVersion' },
  0x4285: { name: 'DocTypeReadVersion' },
  0x18538067: { name: 'Segment', ctx: 'segment' },
  0x114d9b74: { name: 'SeekHead', ctx: 'seekhead' },
  0x4dbb: { name: 'Seek', ctx: 'seek' },
  0x53ab: { name: 'SeekID' }, 0x53ac: { name: 'SeekPosition' },
  0x1549a966: { name: 'Info', ctx: 'info' },
  0x73a4: { name: 'SegmentUUID' }, 0x7384: { name: 'SegmentFilename' },
  0x3cb923: { name: 'PrevUUID' }, 0x3c83ab: { name: 'PrevFilename' },
  0x3eb923: { name: 'NextUUID' }, 0x3e83bb: { name: 'NextFilename' },
  0x4444: { name: 'SegmentFamily' },
  0x6924: { name: 'ChapterTranslate', ctx: 'chaptertranslate' },
  0x69fc: { name: 'ChapterTranslateEditionUID' },
  0x69bf: { name: 'ChapterTranslateCodec' },
  0x69a5: { name: 'ChapterTranslateID' },
  0x2ad7b1: { name: 'TimestampScale' }, 0x4489: { name: 'Duration' },
  0x4461: { name: 'DateUTC' }, 0x7ba9: { name: 'Title' },
  0x4d80: { name: 'MuxingApp' }, 0x5741: { name: 'WritingApp' },
  0x1654ae6b: { name: 'Tracks', ctx: 'tracks' },
  0xae: { name: 'TrackEntry', ctx: 'track' },
  0xd7: { name: 'TrackNumber' }, 0x73c5: { name: 'TrackUID' },
  0x83: { name: 'TrackType' }, 0xb9: { name: 'FlagEnabled' },
  0x88: { name: 'FlagDefault' }, 0x55aa: { name: 'FlagForced' },
  0x55ab: { name: 'FlagHearingImpaired' },
  0x55ac: { name: 'FlagVisualImpaired' },
  0x55ad: { name: 'FlagTextDescriptions' },
  0x55ae: { name: 'FlagOriginal' }, 0x55af: { name: 'FlagCommentary' },
  0x9c: { name: 'FlagLacing' }, 0x6de7: { name: 'MinCache' },
  0x6df8: { name: 'MaxCache' }, 0x23e383: { name: 'DefaultDuration' },
  0x234e7a: { name: 'DefaultDecodedFieldDuration' },
  0x23314f: { name: 'TrackTimestampScale' },
  0x55ee: { name: 'MaxBlockAdditionID' }, 0x536e: { name: 'Name' },
  0x56aa: { name: 'CodecDelay' }, 0x56bb: { name: 'SeekPreRoll' },
  0x22b59c: { name: 'Language' }, 0x22b59d: { name: 'LanguageBCP47' },
  0x86: { name: 'CodecID' }, 0x63a2: { name: 'CodecPrivate' },
  0x258688: { name: 'CodecName' }, 0x7446: { name: 'AttachmentLink' },
  0x3a9697: { name: 'CodecSettings' }, 0x3b4040: { name: 'CodecInfoURL' },
  0x26b240: { name: 'CodecDownloadURL' }, 0xaa: { name: 'CodecDecodeAll' },
  0x6fab: { name: 'TrackOverlay' },
  0x6624: { name: 'TrackTranslate', ctx: 'tracktranslate' },
  0x66fc: { name: 'TrackTranslateEditionUID' },
  0x66bf: { name: 'TrackTranslateCodec' },
  0x66a5: { name: 'TrackTranslateTrackID' },
  0xe0: { name: 'Video', ctx: 'video' },
  0xe1: { name: 'Audio', ctx: 'audio' },
  0xe2: { name: 'TrackOperation', ctx: 'trackoperation' },
  0x6d80: { name: 'ContentEncodings', ctx: 'contentencodings' },
  0x9a: { name: 'FlagInterlaced' }, 0x9d: { name: 'FieldOrder' },
  0x53b8: { name: 'StereoMode' }, 0x53c0: { name: 'AlphaMode' },
  0x53b9: { name: 'OldStereoMode' }, 0xb0: { name: 'PixelWidth' },
  0xba: { name: 'PixelHeight' }, 0x54aa: { name: 'PixelCropBottom' },
  0x54bb: { name: 'PixelCropTop' }, 0x54cc: { name: 'PixelCropLeft' },
  0x54dd: { name: 'PixelCropRight' }, 0x54b0: { name: 'DisplayWidth' },
  0x54ba: { name: 'DisplayHeight' }, 0x54b2: { name: 'DisplayUnit' },
  0x54b3: { name: 'AspectRatioType' }, 0x2eb524: { name: 'UncompressedFourCC' },
  0x2fb523: { name: 'GammaValue' }, 0x2383e3: { name: 'FrameRate' },
  0x55b0: { name: 'Colour', ctx: 'colour' },
  0x7670: { name: 'Projection', ctx: 'projection' },
  0x55b1: { name: 'MatrixCoefficients' }, 0x55b2: { name: 'BitsPerChannel' },
  0x55b3: { name: 'ChromaSubsamplingHorz' },
  0x55b4: { name: 'ChromaSubsamplingVert' },
  0x55b5: { name: 'CbSubsamplingHorz' }, 0x55b6: { name: 'CbSubsamplingVert' },
  0x55b7: { name: 'ChromaSitingHorz' }, 0x55b8: { name: 'ChromaSitingVert' },
  0x55b9: { name: 'Range' }, 0x55ba: { name: 'TransferCharacteristics' },
  0x55bb: { name: 'Primaries' }, 0x55bc: { name: 'MaxCLL' },
  0x55bd: { name: 'MaxFALL' },
  0x55d0: { name: 'MasteringMetadata', ctx: 'mastering' },
  0x55d1: { name: 'PrimaryRChromaticityX' },
  0x55d2: { name: 'PrimaryRChromaticityY' },
  0x55d3: { name: 'PrimaryGChromaticityX' },
  0x55d4: { name: 'PrimaryGChromaticityY' },
  0x55d5: { name: 'PrimaryBChromaticityX' },
  0x55d6: { name: 'PrimaryBChromaticityY' },
  0x55d7: { name: 'WhitePointChromaticityX' },
  0x55d8: { name: 'WhitePointChromaticityY' },
  0x55db: { name: 'LuminanceMax' }, 0x55dc: { name: 'LuminanceMin' },
  0x7671: { name: 'ProjectionType' }, 0x7672: { name: 'ProjectionPrivate' },
  0x7673: { name: 'ProjectionPoseYaw' }, 0x7674: { name: 'ProjectionPosePitch' },
  0x7675: { name: 'ProjectionPoseRoll' },
  0xb5: { name: 'SamplingFrequency' }, 0x78b5: { name: 'OutputSamplingFrequency' },
  0x9f: { name: 'Channels' }, 0x7d7b: { name: 'ChannelPositions' },
  0x6264: { name: 'BitDepth' },
  0xe3: { name: 'TrackCombinePlanes', ctx: 'combineplanes' },
  0xe9: { name: 'TrackJoinBlocks', ctx: 'joinblocks' },
  0xe4: { name: 'TrackPlane', ctx: 'trackplane' },
  0xe5: { name: 'TrackPlaneUID' }, 0xe6: { name: 'TrackPlaneType' },
  0xed: { name: 'TrackJoinUID' },
  0x6240: { name: 'ContentEncoding', ctx: 'contentencoding' },
  0x5031: { name: 'ContentEncodingOrder' },
  0x5032: { name: 'ContentEncodingScope' },
  0x5033: { name: 'ContentEncodingType' },
  0x5034: { name: 'ContentCompression', ctx: 'compression' },
  0x5035: { name: 'ContentEncryption', ctx: 'encryption' },
  0x4254: { name: 'ContentCompAlgo' }, 0x4255: { name: 'ContentCompSettings' },
  0x47e1: { name: 'ContentEncAlgo' }, 0x47e2: { name: 'ContentEncKeyID' },
  0x47e7: { name: 'ContentEncAESSettings', ctx: 'aessettings' },
  0x47e8: { name: 'AESSettingsCipherMode' },
  0x47e3: { name: 'ContentSignature' }, 0x47e4: { name: 'ContentSigKeyID' },
  0x47e5: { name: 'ContentSigAlgo' }, 0x47e6: { name: 'ContentSigHashAlgo' },
  0x1f43b675: { name: 'Cluster', ctx: 'cluster' },
  0xe7: { name: 'Timestamp' },
  0x5854: { name: 'SilentTracks', ctx: 'silenttracks' },
  0x58d7: { name: 'SilentTrackNumber' },
  0xa7: { name: 'Position' }, 0xab: { name: 'PrevSize' },
  0xa3: { name: 'SimpleBlock' },
  0xa0: { name: 'BlockGroup', ctx: 'blockgroup' },
  0xa1: { name: 'Block' }, 0xa2: { name: 'BlockVirtual' },
  0x75a1: { name: 'BlockAdditions', ctx: 'blockadditions' },
  0x9b: { name: 'BlockDuration' }, 0xfa: { name: 'ReferencePriority' },
  0xfb: { name: 'ReferenceBlock' }, 0xfd: { name: 'ReferenceVirtual' },
  0xa4: { name: 'CodecState' }, 0x75a2: { name: 'DiscardPadding' },
  0x8e: { name: 'Slices', ctx: 'slices' },
  0xa6: { name: 'BlockMore', ctx: 'blockmore' },
  0xee: { name: 'BlockAddID' }, 0xa5: { name: 'BlockAdditional' },
  0x8f: { name: 'TimeSlice', ctx: 'timeslice' },
  0xcc: { name: 'LaceNumber' }, 0xcd: { name: 'FrameNumber' },
  0xcb: { name: 'SliceBlockAdditionID' }, 0xce: { name: 'Delay' },
  0xcf: { name: 'SliceDuration' },
  0x1c53bb6b: { name: 'Cues', ctx: 'cues' },
  0xbb: { name: 'CuePoint', ctx: 'cuepoint' },
  0xb3: { name: 'CueTime' },
  0xb7: { name: 'CueTrackPositions', ctx: 'cuetrackpos' },
  0xf7: { name: 'CueTrack' }, 0xf1: { name: 'CueClusterPosition' },
  0xf0: { name: 'CueRelativePosition' }, 0xb2: { name: 'CueDuration' },
  0x5378: { name: 'CueBlockNumber' }, 0xea: { name: 'CueCodecState' },
  0xdb: { name: 'CueReference', ctx: 'cueref' },
  0x96: { name: 'CueRefTime' }, 0x97: { name: 'CueRefCluster' },
  0x535f: { name: 'CueRefNumber' }, 0xeb: { name: 'CueRefCodecState' },
  0x1941a469: { name: 'Attachments', ctx: 'attachments' },
  0x61a7: { name: 'AttachedFile', ctx: 'attachedfile' },
  0x467e: { name: 'FileDescription' }, 0x466e: { name: 'FileName' },
  0x4660: { name: 'FileMimeType' }, 0x465c: { name: 'FileData' },
  0x46ae: { name: 'FileUID' }, 0x4675: { name: 'FileReferral' },
  0x4661: { name: 'FileUsedStartTime' }, 0x4662: { name: 'FileUsedEndTime' },
  0x1043a770: { name: 'Chapters', ctx: 'chapters' },
  0x45b9: { name: 'EditionEntry', ctx: 'edition' },
  0x45bc: { name: 'EditionUID' }, 0x45bd: { name: 'EditionFlagHidden' },
  0x45db: { name: 'EditionFlagDefault' }, 0x45dd: { name: 'EditionFlagOrdered' },
  0xb6: { name: 'ChapterAtom', ctx: 'chapter' },
  0x73c4: { name: 'ChapterUID' }, 0x5654: { name: 'ChapterStringUID' },
  0x91: { name: 'ChapterTimeStart' }, 0x92: { name: 'ChapterTimeEnd' },
  0x98: { name: 'ChapterFlagHidden' }, 0x4598: { name: 'ChapterFlagEnabled' },
  0x6e67: { name: 'ChapterSegmentUUID' },
  0x6ebc: { name: 'ChapterSegmentEditionUID' },
  0x63c3: { name: 'ChapterPhysicalEquiv' },
  0x89: { name: 'ChapterTrackNumber' },
  0x80: { name: 'ChapterDisplay', ctx: 'chapterdisplay' },
  0x85: { name: 'ChapString' }, 0x437c: { name: 'ChapLanguage' },
  0x437d: { name: 'ChapLanguageBCP47' }, 0x437e: { name: 'ChapCountry' },
  0x6944: { name: 'ChapProcess', ctx: 'chapprocess' },
  0x6955: { name: 'ChapProcessCodecID' }, 0x450d: { name: 'ChapProcessPrivate' },
  0x6911: { name: 'ChapProcessCommand', ctx: 'chapcommand' },
  0x6922: { name: 'ChapProcessTime' }, 0x6933: { name: 'ChapProcessData' },
  0x1254c367: { name: 'Tags', ctx: 'tags' },
  0x7373: { name: 'Tag', ctx: 'tag' },
  0x63c0: { name: 'Targets', ctx: 'targets' },
  0x68ca: { name: 'TargetTypeValue' }, 0x63ca: { name: 'TargetType' },
  0x63c5: { name: 'TagTrackUID' }, 0x63c9: { name: 'TagEditionUID' },
  0x63c4: { name: 'TagChapterUID' }, 0x63c6: { name: 'TagAttachmentUID' },
  0x67c8: { name: 'SimpleTag', ctx: 'simpletag' },
  0x45a3: { name: 'TagName' }, 0x447a: { name: 'TagLanguage' },
  0x447b: { name: 'TagLanguageBCP47' }, 0x4484: { name: 'TagDefault' },
  0x4487: { name: 'TagString' }, 0x4485: { name: 'TagBinary' },
  0xec: { name: 'Void' }, 0xbf: { name: 'CRC-32' },
};
// 0x8f is TimeSlice in a BlockGroup and ChapterTrack in a chapter.
// Name only, the context decides which one it is.
const CTX_NAME: Record<string, string> = {
  chapter: 'ChapterTrack', slices: 'TimeSlice',
};

const S = (...ids: number[]): Set<number> => new Set(ids);
const CONTEXTS: Record<string, Set<number>> = {
  ebml: S(0x4286, 0x42f7, 0x42f2, 0x42f3, 0x4282, 0x4287, 0x4285),
  segment: S(ID.SeekHead, ID.Info, ID.Tracks, ID.Cluster, ID.Cues,
    ID.Attachments, ID.Chapters, ID.Tags),
  seekhead: S(0x4dbb), seek: S(0x53ab, 0x53ac),
  info: S(ID.SegmentUUID, ID.SegmentFilename, ID.PrevUUID, ID.PrevFilename,
    ID.NextUUID, ID.NextFilename, ID.SegmentFamily, 0x6924, 0x2ad7b1,
    0x4489, ID.DateUTC, ID.Title, ID.MuxingApp, ID.WritingApp),
  chaptertranslate: S(0x69fc, 0x69bf, 0x69a5),
  tracks: S(ID.TrackEntry),
  track: S(0xd7, ID.TrackUID, ID.TrackType, 0xb9, 0x88, 0x55aa, 0x55ab,
    0x55ac, 0x55ad, 0x55ae, 0x55af, 0x9c, 0x6de7, 0x6df8, 0x23e383,
    0x234e7a, 0x23314f, 0x55ee, 0x56aa, 0x56bb, ID.Name, 0x22b59c, 0x22b59d, 0x86,
    0x63a2, ID.CodecName, ID.AttachmentLink, ID.CodecSettings,
    ID.CodecInfoURL, ID.CodecDownloadURL, 0xaa, 0x6fab, 0x6624,
    0xe0, 0xe1, 0xe2, 0x6d80),
  tracktranslate: S(0x66fc, 0x66bf, 0x66a5),
  video: S(0x9a, 0x9d, 0x53b8, 0x53c0, 0x53b9, ID.PixelWidth,
    ID.PixelHeight, 0x54aa, 0x54bb, 0x54cc, 0x54dd, ID.DisplayWidth,
    ID.DisplayHeight, 0x54b2, 0x54b3, 0x2eb524, 0x2fb523, 0x2383e3,
    0x55b0, 0x7670),
  colour: S(0x55b1, 0x55b2, 0x55b3, 0x55b4, 0x55b5, 0x55b6, 0x55b7,
    0x55b8, 0x55b9, 0x55ba, 0x55bb, 0x55bc, 0x55bd, 0x55d0),
  mastering: S(0x55d1, 0x55d2, 0x55d3, 0x55d4, 0x55d5, 0x55d6,
    0x55d7, 0x55d8, 0x55db, 0x55dc),
  projection: S(0x7671, 0x7672, 0x7673, 0x7674, 0x7675),
  audio: S(0xb5, 0x78b5, 0x9f, 0x7d7b, 0x6264),
  trackoperation: S(0xe3, 0xe9), combineplanes: S(0xe4),
  trackplane: S(0xe5, 0xe6), joinblocks: S(0xed),
  contentencodings: S(0x6240),
  contentencoding: S(0x5031, 0x5032, 0x5033, ID.ContentCompression,
    ID.ContentEncryption),
  compression: S(0x4254, 0x4255),
  encryption: S(0x47e1, 0x47e2, 0x47e7, 0x47e3, 0x47e4, 0x47e5, 0x47e6),
  aessettings: S(0x47e8),
  cluster: S(0xe7, 0x5854, 0xa7, 0xab, ID.SimpleBlock, 0xa0),
  silenttracks: S(0x58d7),
  blockgroup: S(ID.Block, 0xa2, 0x75a1, 0x9b, 0xfa, 0xfb, 0xfd,
    0xa4, 0x75a2, 0x8e),
  blockadditions: S(0xa6), blockmore: S(0xee, 0xa5),
  slices: S(0x8f), timeslice: S(0xcc, 0xcd, 0xcb, 0xce, 0xcf),
  cues: S(0xbb), cuepoint: S(0xb3, 0xb7),
  cuetrackpos: S(0xf7, 0xf1, 0xf0, 0xb2, 0x5378, 0xea, 0xdb),
  cueref: S(0x96, 0x97, 0x535f, 0xeb),
  attachments: S(ID.AttachedFile),
  attachedfile: S(ID.FileDescription, ID.FileName, ID.FileMimeType,
    ID.FileData, 0x46ae, 0x4675, 0x4661, 0x4662),
  chapters: S(0x45b9),
  edition: S(0x45bc, 0x45bd, 0x45db, 0x45dd, 0xb6),
  chapter: S(0xb6, 0x73c4, ID.ChapterStringUID, 0x91, 0x92, 0x98,
    0x4598, 0x6e67, 0x6ebc, 0x63c3, 0x8f, 0x80, 0x6944),
  chaptertrack: S(0x89),
  chapterdisplay: S(ID.ChapString, 0x437c, 0x437d, 0x437e),
  chapprocess: S(0x6955, 0x450d, 0x6911), chapcommand: S(0x6922, 0x6933),
  tags: S(0x7373), tag: S(0x63c0, ID.SimpleTag),
  targets: S(0x68ca, 0x63ca, 0x63c5, 0x63c9, 0x63c4, 0x63c6),
  simpletag: S(ID.TagName, 0x447a, 0x447b, 0x4484, ID.TagString,
    ID.TagBinary, ID.SimpleTag),
};
const LEVEL1 = CONTEXTS.segment!;
const ALL_KNOWN = new Set(Object.keys(ELEMENTS).map(Number));
// Whole-carrier metadata: voided as one element, children only read
// for the report.
const CARRIERS = new Set<number>([ID.Tags, ID.Attachments, ID.Chapters]);
// Info/track leaves that are metadata wherever they sit.
const META_LEAVES = new Set<number>([
  ID.SegmentUUID, ID.SegmentFilename, ID.PrevUUID, ID.PrevFilename,
  ID.NextUUID, ID.NextFilename, ID.SegmentFamily, ID.DateUTC, ID.Title,
  ID.MuxingApp, ID.WritingApp, ID.Name, ID.CodecName, ID.CodecSettings,
  ID.CodecInfoURL, ID.CodecDownloadURL, ID.AttachmentLink,
]);

const MAX_DEPTH = 32;
const MAX_ELEMENTS = 2_000_000;
const UTF8 = new TextDecoder('utf-8');

interface Head { id: number; headerLen: number; size: number | null }
function readHead(b: Uint8Array, o: number, bound: number): Head | null {
  if (o >= bound) return null;
  const first = b[o]!;
  if (first === 0) return null;
  let idWidth = 1;
  while (idWidth <= 4 && (first & (0x80 >> (idWidth - 1))) === 0) idWidth++;
  if (idWidth > 4 || o + idWidth > bound) return null;
  let id = 0;
  for (let i = 0; i < idWidth; i++) id = id * 256 + b[o + i]!;
  const so = o + idWidth;
  if (so >= bound) return null;
  const sfirst = b[so]!;
  if (sfirst === 0) return null;
  let sizeWidth = 1;
  while (sizeWidth <= 8 && (sfirst & (0x80 >> (sizeWidth - 1))) === 0) sizeWidth++;
  if (sizeWidth > 8 || so + sizeWidth > bound) return null;
  let size = sfirst & (0xff >> sizeWidth);
  for (let i = 1; i < sizeWidth; i++) size = size * 256 + b[so + i]!;
  const unknown = size === 2 ** (7 * sizeWidth) - 1;
  return { id, headerLen: idWidth + sizeWidth, size: unknown ? null : size };
}

export function matroskaFormat(b: Uint8Array): 'mkv' | 'webm' | null {
  if (b.byteLength < 4 || b[0] !== 0x1a || b[1] !== 0x45
      || b[2] !== 0xdf || b[3] !== 0xa3) return null;
  const head = readHead(b, 0, b.byteLength);
  if (!head || head.id !== ID.EBML) return null;
  const start = head.headerLen;
  const bound = head.size === null
    ? Math.min(b.byteLength, start + 4096)
    : Math.min(b.byteLength, start + head.size);
  let pos = start;
  while (pos < bound) {
    const h = readHead(b, pos, bound);
    if (!h || h.size === null) return null;
    const payload = pos + h.headerLen;
    if (h.id === ID.DocType) {
      const text = UTF8.decode(b.subarray(payload,
        Math.min(bound, payload + h.size))).replace(/\0+$/, '').trim();
      return text === 'matroska' ? 'mkv' : text === 'webm' ? 'webm' : null;
    }
    pos = payload + h.size;
  }
  return null;
}

interface Range { offset: number; length: number; kind: string }
interface Frame {
  ctx: string; id: number; offset: number; end: number;
  track?: { type: number; w: number; h: number; dw: number; dh: number };
  simpleTag?: { name?: string; value?: string; binary?: number };
  attached?: { mime?: string; dataBytes: number };
  carrier?: { name: string; tagsBefore: number };
}
interface Analysis {
  format: 'mkv' | 'webm';
  segments: Segment[];
  tags: ReturnType<typeof finishTags>;
  warnings: string[];
  intervals: CoverageInterval[];
  voidRanges: Range[];
  zeroRanges: Range[];
  crcs: Array<{ offset: number; length: number; parentEnd: number }>;
  blockers: string[];
  truncateTo: number;
  hasSegment: boolean; hasTracks: boolean; hasCluster: boolean;
  chaptersPresent: boolean;
  dimensions?: { width: number; height: number };
  pixelUpperBound?: { width: number; height: number };
}

const hex = (b: Uint8Array): string =>
  [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const isZero = (b: Uint8Array): boolean => b.every((x) => x === 0);
const uint = (b: Uint8Array): number => {
  let v = 0;
  for (const x of b) v = v * 256 + x;
  return v;
};
const text = (b: Uint8Array): string =>
  UTF8.decode(b).replace(/\0+$/, '');

// SimpleTag name -> report key. Names are uppercase by spec but
// muxers do whatever, so normalize first.
const TAG_KEYS: Record<string, string> = {
  LOCATION: 'GPSPosition', GPS: 'GPSPosition',
  GPS_COORDINATES: 'GPSPosition', COM_GPS: 'GPSPosition',
  ARTIST: 'Artist', ALBUM_ARTIST: 'Artist', PERFORMER: 'Artist',
  DIRECTOR: 'Artist', PRODUCER: 'Artist', COMPOSER: 'Composer',
  AUTHOR: 'Author', WRITER: 'Author', ENCODED_BY: 'Author',
  TITLE: 'Title', SUBTITLE: 'Title',
  DATE: 'CreateDate', DATE_RECORDED: 'CreateDate',
  DATE_RELEASED: 'CreateDate', DATE_TAGGED: 'CreateDate',
  CREATION_TIME: 'CreateDate', ENCODED_DATE: 'CreateDate',
  ENCODER: 'Software', ENCODING_SETTINGS: 'Software',
  COMMENT: 'Comment', DESCRIPTION: 'Comment', SYNOPSIS: 'Comment',
  COPYRIGHT: 'Copyright', ISRC: 'ISRC',
  // Duration/bitrate duplicate what the container already says
  // about the content itself. Listed, not flagged.
  DURATION: 'Duration', BPS: 'Bitrate',
};

function analyze(b: Uint8Array, format: 'mkv' | 'webm'): Analysis {
  const segments: Segment[] = [];
  const sink = newTagSink();
  const warnings: string[] = [];
  const intervals: CoverageInterval[] = [];
  const voidRanges: Range[] = [];
  const zeroRanges: Range[] = [];
  const crcs: Analysis['crcs'] = [];
  const blockers: string[] = [];
  const stack: Frame[] = [];
  let tagsAdded = 0;
  let elements = 0;
  let suppressedSegments = 0;
  let hasSegment = false; let hasTracks = false; let hasCluster = false;
  let chaptersPresent = false;
  let dimensions: Analysis['dimensions'];
  let pixelUpperBound: Analysis['pixelUpperBound'];
  let truncateTo = b.byteLength;
  let warnedEncryption = false;
  let warnedElementCap = false;

  const tag = (key: string, value: string, offset: number, length: number): void => {
    tagsAdded++;
    addTag(sink, { key, value, offset, length });
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label = kind): void => {
    if (!pushSegment(segments, { offset, length, kind, label, classification })) {
      suppressedSegments++;
    }
  };
  const interval = (offset: number, length: number,
    classification: CoverageInterval['classification'], priority = 0): void => {
    if (length > 0) {
      intervals.push({ offset, length, classification,
        ...(priority ? { priority } : {}) });
    }
  };
  const nameOf = (id: number, ctx: string): string =>
    (id === 0x8f && CTX_NAME[ctx]) || ELEMENTS[id]?.name || `0x${id.toString(16)}`;
  const frame = (): Frame | undefined => stack[stack.length - 1];
  const trackFrame = (): Frame | undefined =>
    [...stack].reverse().find((f) => f.track);

  // Bytes no element explains. >=2 bytes becomes a Void in scrub
  // (players skip it, offsets stay); a lone byte just gets zeroed.
  const gap = (offset: number, length: number, ctx: string): void => {
    if (length <= 0) return;
    warnings.push(`${format.toUpperCase()}: ${length} garbage byte(s) at ${offset} inside ${ctx}`);
    if (length >= 2) voidRanges.push({ offset, length, kind: 'GAP' });
    else zeroRanges.push({ offset, length, kind: 'GAP' });
  };

  // Find where parsing can resume after garbage: a known element for
  // this context whose size fits and is followed by another known
  // element (or the parent end). One lucky byte match is not enough.
  const resync = (ctx: string, from: number, bound: number,
    stopIds: Set<number>): number => {
    const known = CONTEXTS[ctx]!;
    for (let i = from; i + 1 < bound; i++) {
      const h = readHead(b, i, bound);
      if (!h) continue;
      if (stopIds.has(h.id) && h.size !== null) return i;
      if (!known.has(h.id) && h.id !== ID.Void && h.id !== ID.Crc) continue;
      if (h.size === null) {
        if (ELEMENTS[h.id]?.ctx) return i;
        continue;
      }
      const end = i + h.headerLen + h.size;
      if (end > bound) continue;
      if (end === bound) return i;
      const next = readHead(b, end, bound);
      if (next && (known.has(next.id) || stopIds.has(next.id)
          || next.id === ID.Void || next.id === ID.Crc)) return i;
    }
    return -1;
  };

  function leafTag(id: number, payload: Uint8Array, offset: number,
    length: number): void {
    const str = (): string => text(payload);
    switch (id) {
      case ID.Title: case ID.MuxingApp: case ID.WritingApp:
      case ID.SegmentFilename: case ID.PrevFilename: case ID.NextFilename:
      case ID.Name: case ID.CodecName: case ID.CodecSettings:
      case ID.CodecInfoURL: case ID.CodecDownloadURL: {
        const v = str();
        if (v.trim() === '') return;
        const key = id === ID.Name ? 'TrackName' : nameOf(id, '');
        tag(key, v, offset, length);
        voidRanges.push({ offset, length, kind: nameOf(id, '') });
        return;
      }
      case ID.SegmentUUID: case ID.PrevUUID: case ID.NextUUID:
      case ID.SegmentFamily: {
        if (payload.byteLength === 0 || isZero(payload)) return;
        tag(nameOf(id, ''), hex(payload), offset, length);
        voidRanges.push({ offset, length, kind: nameOf(id, '') });
        return;
      }
      case ID.DateUTC: {
        if (payload.byteLength === 0 || payload.byteLength > 8
            || isZero(payload)) return;
        let ns = 0n;
        for (const x of payload) ns = ns * 256n + BigInt(x);
        if (payload[0]! & 0x80) ns -= 1n << BigInt(8 * payload.byteLength);
        const ms = Date.UTC(2001, 0, 1) + Number(ns / 1_000_000n);
        const d = new Date(ms);
        const v = Number.isFinite(ms) && d.getUTCFullYear() >= 1970
          && d.getUTCFullYear() <= 2100
          ? d.toISOString() : `${ns} ns since 2001-01-01`;
        tag('DateUTC', v, offset, length);
        voidRanges.push({ offset, length, kind: 'DateUTC' });
        return;
      }
      case ID.AttachmentLink:
        // Points at an attachment that scrub voids; dangling link
        // goes too, no tag (it names nothing by itself).
        voidRanges.push({ offset, length, kind: 'AttachmentLink' });
        return;
      default:
    }
  }

  function finalize(f: Frame): void {
    if (f.track) {
      const t = f.track;
      const w = t.w || t.dw; const h = t.h || t.dh;
      if (w > 0 && h > 0) {
        pixelUpperBound = maxDims(pixelUpperBound, w, h);
        if (!dimensions && (t.type === 1 || t.type === 0)) {
          dimensions = { width: w, height: h };
        }
      }
    }
    if (f.simpleTag) {
      const st = f.simpleTag;
      const name = (st.name ?? '').trim().toUpperCase().replace(/[\s-]+/g, '_');
      if (st.binary !== undefined) {
        tag('EmbeddedObject',
          `${name || 'tag'} binary, ${st.binary} bytes`, f.offset, f.end - f.offset);
      } else if (st.value !== undefined && st.value.trim() !== '') {
        tag(TAG_KEYS[name] ?? `Tag:${name || '?'}`,
          st.value, f.offset, f.end - f.offset);
      }
    }
    if (f.attached) {
      tag('EmbeddedObject',
        `${f.attached.mime || 'attached file'}, ${f.attached.dataBytes} bytes`,
        f.offset, f.end - f.offset);
    }
    if (f.carrier && tagsAdded === f.carrier.tagsBefore) {
      tag(f.carrier.name, 'present but empty', f.offset, f.end - f.offset);
    }
  }

  // Walk children of a master. bound is the hard end (parent end or
  // EOF); unknownSize masters end at the first element that cant be
  // their child. Returns the actual end position.
  function walkChildren(ctx: string, start: number, bound: number,
    unknownSize: boolean, stopIds: Set<number>, depth: number): number {
    const known = CONTEXTS[ctx]!;
    let pos = start;
    while (pos < bound) {
      if (++elements > MAX_ELEMENTS) {
        if (!warnedElementCap) {
          warnedElementCap = true;
          warnings.push(`${format.toUpperCase()}: too many elements, tail not inspected element by element`);
        }
        interval(pos, bound - pos, ctx === 'cluster' ? 'image' : 'structural');
        return bound;
      }
      const head = readHead(b, pos, bound);
      if (!head) {
        if (ctx === 'cluster') {
          blockers.push('MKV: garbage inside cluster, cant tell stash from frames, refusing to scrub');
          warnings.push(`${format.toUpperCase()}: unparseable bytes inside cluster at ${pos}`);
          interval(pos, bound - pos, 'image');
          return bound;
        }
        const at = resync(ctx, pos + 1, bound, stopIds);
        if (at === -1) { gap(pos, bound - pos, ctx); return bound; }
        gap(pos, at - pos, ctx);
        pos = at;
        continue;
      }
      const { id } = head;
      if (unknownSize && stopIds.has(id)) return pos;
      const isKnown = known.has(id) || id === ID.Void || id === ID.Crc;
      if (!isKnown && unknownSize && ALL_KNOWN.has(id)) return pos;
      const payloadAt = pos + head.headerLen;
      const info = ELEMENTS[id];
      const name = nameOf(id, ctx);

      if (!isKnown) {
        // Unknown element: stash until proven otherwise.
        if (head.size === null) {
          blockers.push(`MKV: unknown element ${name} with unknown size at ${pos}, refusing to scrub`);
          tag('UnknownElement', `${name} at ${pos}, unknown size`, pos, bound - pos);
          seg(pos, bound - pos, 'UnknownElement', 'metadata', name);
          interval(pos, bound - pos, 'metadata', 1);
          return bound;
        }
        const end = Math.min(bound, payloadAt + head.size);
        if (payloadAt + head.size > bound) {
          warnings.push(`${format.toUpperCase()}: ${name} overruns its parent at ${pos}`);
          tag('TruncatedElement', `${name} at ${pos} overruns parent`, pos, end - pos);
          if (bound < b.byteLength) {
            blockers.push(`MKV: ${name} size lies past its parent at ${pos}, refusing to scrub`);
          }
        } else {
          tag('UnknownElement', `${name}, ${head.size} bytes`, pos, end - pos);
        }
        seg(pos, end - pos, 'UnknownElement', 'metadata', name);
        interval(pos, end - pos, 'metadata', 1);
        voidRanges.push({ offset: pos, length: end - pos, kind: 'UnknownElement' });
        pos = end;
        continue;
      }

      // Known element. Work out its end, walking masters.
      let end: number;
      let childCtx: string | undefined;
      if (id === 0x8f) childCtx = ctx === 'chapter' ? 'chaptertrack' : 'timeslice';
      else childCtx = info?.ctx;
      const isMaster = childCtx !== undefined;
      let overrun = false;
      if (head.size === null) {
        if (!isMaster) {
          blockers.push(`MKV: ${name} with unknown size at ${pos}, refusing to scrub`);
          warnings.push(`${format.toUpperCase()}: ${name} has unknown size (leaf) at ${pos}`);
          tag('TruncatedElement', `${name} unknown size`, pos, bound - pos);
          seg(pos, bound - pos, name, 'metadata');
          interval(pos, bound - pos, 'metadata', 1);
          return bound;
        }
        end = bound; // provisional, walk decides
      } else {
        end = payloadAt + head.size;
        if (end > bound) {
          overrun = true;
          warnings.push(`${format.toUpperCase()}: ${name} overruns ${bound >= b.byteLength ? 'file (truncated)' : 'its parent'} at ${pos}`);
          tag('TruncatedElement', `${name} at ${pos} overruns`, pos, bound - pos);
          if (bound < b.byteLength) {
            blockers.push(`MKV: ${name} size lies past its parent at ${pos}, refusing to scrub`);
          }
          end = bound;
        }
      }
      const payload = b.subarray(payloadAt, Math.min(end, payloadAt + (head.size ?? 0)));

      // Classification + report segment.
      const isCarrier = CARRIERS.has(id);
      const isMetaLeaf = META_LEAVES.has(id) || id === ID.TrackUID
        || id === ID.ChapString || id === ID.ChapterStringUID
        || id === ID.FileName || id === ID.FileDescription;
      const cls: Segment['classification'] = isCarrier || isMetaLeaf
        ? 'metadata'
        : id === ID.Cluster || id === ID.SimpleBlock || id === ID.Block
          ? 'image' : 'structural';
      if ((ctx === 'segment' || ctx === 'ebml' || id === ID.TrackEntry
          || isCarrier || isMetaLeaf) && head.size !== null) {
        seg(pos, end - pos, name, cls);
      }
      if (isCarrier && head.size !== null) interval(pos, end - pos, 'metadata');
      else if (isMaster) interval(pos, head.headerLen, 'structural');
      else interval(pos, end - pos, cls, cls === 'metadata' ? 1 : 0);

      if (id === ID.Tracks) hasTracks = true;
      if (id === ID.Cluster) hasCluster = true;
      if (id === ID.Chapters) chaptersPresent = true;
      if (isCarrier && !overrun) {
        voidRanges.push({ offset: pos, length: end - pos, kind: name });
      } else if (isCarrier && overrun && bound >= b.byteLength) {
        voidRanges.push({ offset: pos, length: end - pos, kind: name });
      }

      // Leaf handling.
      if (!isMaster) {
        if (id === ID.Void) {
          if (!isZero(payload)) {
            const nz = payload.filter((x) => x !== 0).length;
            tag('NonZeroPad', `${nz} non-zero byte(s) hiding in a Void element`, pos, end - pos);
            seg(pos, end - pos, 'Void', 'metadata');
            interval(pos, end - pos, 'metadata', 1);
            zeroRanges.push({ offset: payloadAt, length: payload.byteLength, kind: 'Void' });
          }
        } else if (id === ID.Crc) {
          const parent = frame();
          crcs.push({ offset: pos, length: end - pos,
            parentEnd: parent ? parent.end : bound });
        } else if (id === ID.TrackUID) {
          if (payload.byteLength > 0 && !isZero(payload)) {
            tag('TrackUID', hex(payload), pos, end - pos);
            zeroRanges.push({ offset: payloadAt, length: payload.byteLength, kind: 'TrackUID' });
          }
        } else if (META_LEAVES.has(id)) {
          leafTag(id, payload, pos, end - pos);
        } else if (id === ID.TrackType) {
          const tf = trackFrame(); if (tf?.track) tf.track.type = uint(payload);
        } else if (id === ID.PixelWidth || id === ID.PixelHeight
            || id === ID.DisplayWidth || id === ID.DisplayHeight) {
          const tf = trackFrame();
          if (tf?.track) {
            const v = uint(payload);
            if (id === ID.PixelWidth) tf.track.w = v;
            else if (id === ID.PixelHeight) tf.track.h = v;
            else if (id === ID.DisplayWidth) tf.track.dw = v;
            else tf.track.dh = v;
          }
        } else if (id === ID.SimpleBlock || id === ID.Block) {
          // Track number vint + int16 timecode + flags: 4 bytes min.
          let bad = payload.byteLength < 4 || payload[0] === 0;
          if (!bad) {
            let w = 1;
            while (w <= 8 && (payload[0]! & (0x80 >> (w - 1))) === 0) w++;
            bad = w > 8 || w + 3 > payload.byteLength;
          }
          if (bad && !overrun) {
            tag('UnknownFrame', `malformed ${name} at ${pos}`, pos, end - pos);
            warnings.push(`${format.toUpperCase()}: malformed ${name} at ${pos}`);
          }
        } else if (id === ID.TagName || id === ID.TagString
            || id === ID.TagBinary) {
          const f = frame();
          if (f?.simpleTag) {
            if (id === ID.TagName) f.simpleTag.name = text(payload);
            else if (id === ID.TagString) f.simpleTag.value = text(payload);
            else f.simpleTag.binary = payload.byteLength;
          }
        } else if (id === ID.FileName || id === ID.FileDescription) {
          const v = text(payload);
          if (v.trim() !== '') tag(name, v, pos, end - pos);
        } else if (id === ID.FileMimeType) {
          const f = frame();
          if (f?.attached) f.attached.mime = text(payload);
        } else if (id === ID.FileData) {
          const f = frame();
          if (f?.attached) f.attached.dataBytes = payload.byteLength;
        } else if (id === ID.ChapString) {
          const v = text(payload);
          if (v.trim() !== '') tag('ChapterName', v, pos, end - pos);
        } else if (id === ID.ChapterStringUID) {
          const v = text(payload);
          if (v.trim() !== '') tag('ChapterStringUID', v, pos, end - pos);
        }
        pos = end;
        continue;
      }

      // Master: walk children.
      if (depth >= MAX_DEPTH) {
        warnings.push(`${format.toUpperCase()}: ${name} nested too deep at ${pos}, not inspected inside`);
        tag('UnknownElement', `${name} nested too deep`, pos, end - pos);
        if (!isCarrier) {
          voidRanges.push({ offset: pos, length: end - pos, kind: name });
        }
        pos = end;
        continue;
      }
      if ((id === ID.ContentEncryption || id === ID.ContentCompression)
          && !warnedEncryption) {
        warnedEncryption = true;
        warnings.push(`${format.toUpperCase()}: track content ${id === ID.ContentEncryption ? 'encryption' : 'compression'} present, frame bytes not inspected`);
      }
      const f: Frame = { ctx: childCtx!, id, offset: pos, end };
      if (id === ID.TrackEntry) f.track = { type: 0, w: 0, h: 0, dw: 0, dh: 0 };
      if (id === ID.SimpleTag) f.simpleTag = {};
      if (id === ID.AttachedFile) f.attached = { dataBytes: 0 };
      if (isCarrier) f.carrier = { name, tagsBefore: tagsAdded };
      stack.push(f);
      const childStop = new Set(stopIds);
      if (head.size === null) {
        // Siblings of this master also end it.
        for (const sib of known) childStop.add(sib);
        if (ctx === 'segment') for (const l1 of LEVEL1) childStop.add(l1);
      }
      const actualEnd = walkChildren(childCtx!, payloadAt, end,
        head.size === null, childStop, depth + 1);
      stack.pop();
      f.end = actualEnd;
      finalize(f);
      if (head.size === null) {
        if (ctx === 'segment' || ctx === 'ebml' || id === ID.TrackEntry
            || isCarrier || isMetaLeaf) {
          seg(pos, actualEnd - pos, name, cls);
        }
        if (isCarrier) {
          const vr = voidRanges.find((x) => x.offset === pos && x.kind === name);
          if (vr) vr.length = actualEnd - pos;
          else voidRanges.push({ offset: pos, length: actualEnd - pos, kind: name });
          interval(pos, actualEnd - pos, 'metadata');
        }
        end = actualEnd;
      }
      pos = end;
    }
    return pos;
  }

  // EBML header first, then the segment. Anything else at top level
  // is trailing junk (second segment included: players play the
  // first one, the rest is where stuff hides).
  const head = readHead(b, 0, b.byteLength);
  if (!head || head.id !== ID.EBML) {
    warnings.push(`${format.toUpperCase()}: no EBML header`);
    return {
      format, segments, tags: finishTags(sink), warnings,
      intervals, voidRanges, zeroRanges, crcs, blockers, truncateTo,
      hasSegment, hasTracks, hasCluster, chaptersPresent,
    };
  }
  const headerEnd = head.size === null
    ? Math.min(b.byteLength, head.headerLen + 4096)
    : Math.min(b.byteLength, head.headerLen + head.size);
  if (head.size !== null && head.headerLen + head.size > b.byteLength) {
    warnings.push(`${format.toUpperCase()}: EBML header overruns file (truncated)`);
  }
  seg(0, headerEnd, 'EBML', 'structural');
  interval(0, head.headerLen, 'structural');
  stack.push({ ctx: 'ebml', id: ID.EBML, offset: 0, end: headerEnd });
  walkChildren('ebml', head.headerLen, headerEnd, false, new Set(), 0);
  stack.pop();

  let pos = headerEnd;
  const segHead = pos < b.byteLength ? readHead(b, pos, b.byteLength) : null;
  if (segHead && segHead.id === ID.Segment) {
    hasSegment = true;
    const payloadAt = pos + segHead.headerLen;
    const segEnd = segHead.size === null ? b.byteLength
      : Math.min(b.byteLength, payloadAt + segHead.size);
    if (segHead.size !== null && payloadAt + segHead.size > b.byteLength) {
      warnings.push(`${format.toUpperCase()}: Segment overruns file (truncated)`);
      tag('TruncatedElement', 'Segment overruns file', pos, segEnd - pos);
    }
    seg(pos, segEnd - pos, 'Segment', 'structural');
    interval(pos, segHead.headerLen, 'structural');
    stack.push({ ctx: 'segment', id: ID.Segment, offset: pos, end: segEnd });
    const actualEnd = walkChildren('segment', payloadAt, segEnd,
      segHead.size === null, new Set(), 0);
    stack.pop();
    if (segHead.size === null) {
      const s = segments.find((x) => x.offset === pos && x.kind === 'Segment');
      if (s) s.length = actualEnd - pos;
    }
    pos = segEnd;
    if (pos < b.byteLength) {
      const tail = b.subarray(pos);
      seg(pos, tail.byteLength, 'TRAILING', 'trailing', 'bytes after segment');
      interval(pos, tail.byteLength, 'trailing');
      if (!isZero(tail)) {
        tag('JunkBytes', `${tail.byteLength} byte(s) after the segment`, pos, tail.byteLength);
      }
      truncateTo = pos;
    }
  } else if (pos < b.byteLength) {
    warnings.push(`${format.toUpperCase()}: no Segment element`);
    seg(pos, b.byteLength - pos, 'TRAILING', 'trailing', 'no segment');
    interval(pos, b.byteLength - pos, 'trailing');
  }

  if (suppressedSegments > 0) {
    warnings.push(`${format.toUpperCase()}: ${suppressedSegments} more segments aggregated in report`);
  }
  return {
    format, segments, tags: finishTags(sink), warnings: capWarnings(warnings),
    intervals, voidRanges, zeroRanges, crcs, blockers, truncateTo,
    hasSegment, hasTracks, hasCluster, chaptersPresent,
    ...(dimensions ? { dimensions } : {}),
    ...(pixelUpperBound ? { pixelUpperBound } : {}),
  };
}

export function parseMatroska(b: Uint8Array, format: 'mkv' | 'webm'):
  Result<ParsedMedia> {
  const a = analyze(b, format);
  const coverage = computeCoverage(b, a.intervals);
  const findings = classifyTags(a.tags);
  const label = format.toUpperCase();
  if (!a.hasSegment) {
    findings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingSegment',
      preview: `${label}: no Segment element`,
      remediation: 'File is truncated or not really matroska' });
  } else {
    if (!a.hasTracks) {
      findings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
        offset: 0, length: 0, key: 'MissingTracks',
        preview: `${label}: no Tracks element`,
        remediation: 'File is truncated or not really matroska' });
    }
    if (!a.hasCluster) {
      findings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
        offset: 0, length: 0, key: 'MissingCluster',
        preview: `${label}: no Cluster (no media frames)`,
        remediation: 'File is truncated or not really matroska' });
    }
  }
  const unaccounted = unaccountedFinding(coverage);
  if (unaccounted) findings.push(unaccounted);
  return ok({
    format, segments: a.segments, tags: a.tags, findings,
    warnings: a.warnings, coverage,
    ...(a.dimensions ? { dimensions: a.dimensions } : {}),
    ...(a.pixelUpperBound ? { pixelUpperBound: a.pixelUpperBound } : {}),
  });
}

// Replace [offset, offset+length) with a Void element of the same
// total length: 0xEC, size vint, zeros. Length >= 2 always fits.
function voidAt(out: Uint8Array, offset: number, length: number): void {
  out.fill(0, offset, offset + length);
  out[offset] = ID.Void;
  for (let w = 1; w <= 8; w++) {
    const value = length - 1 - w;
    if (value < 0) break;
    if (value < 2 ** (7 * w) - 1) {
      let v = value | (1 << (7 * w));
      for (let i = w; i >= 1; i--) {
        out[offset + i] = v & 0xff;
        v = Math.floor(v / 256);
      }
      return;
    }
  }
}

export function planMatroskaScrub(b: Uint8Array, format: 'mkv' | 'webm'):
  Result<{ bytes: Uint8Array; removed: string[]; warnings: string[] }> {
  const a = analyze(b, format);
  if (a.blockers.length > 0) return err('MALFORMED', a.blockers[0]!);
  if (!a.hasSegment) {
    return err('MALFORMED', `${format.toUpperCase()}: no Segment, refusing to scrub`);
  }
  const warnings: string[] = [];
  const removed: string[] = [];
  const voids = [...a.voidRanges];
  const zeros = [...a.zeroRanges];

  // CRC-32 covers the elements after it inside its parent. If we
  // touch anything in that scope, the crc goes too. Repeat: voiding
  // a crc is itself a touch for an outer scope.
  const voidedCrc = new Set<number>();
  for (let changed = true; changed;) {
    changed = false;
    const mods = [...voids, ...zeros];
    for (const crc of a.crcs) {
      if (voidedCrc.has(crc.offset)) continue;
      const touched = mods.some((m) =>
        m.offset >= crc.offset + crc.length && m.offset < crc.parentEnd
        && m.offset + m.length <= crc.parentEnd);
      if (touched) {
        voidedCrc.add(crc.offset);
        voids.push({ offset: crc.offset, length: crc.length, kind: 'CRC-32' });
        changed = true;
      }
    }
  }

  const out = new Uint8Array(b.subarray(0, a.truncateTo));
  // Widest first so a carrier void swallows ranges inside it.
  voids.sort((x, y) => x.offset - y.offset || y.length - x.length);
  let coveredTo = -1;
  for (const v of voids) {
    if (v.offset < coveredTo) continue;
    if (v.offset + v.length > out.byteLength) continue;
    voidAt(out, v.offset, v.length);
    coveredTo = v.offset + v.length;
    removed.push(v.kind);
  }
  for (const z of zeros) {
    if (z.offset + z.length > out.byteLength) continue;
    out.fill(0, z.offset, z.offset + z.length);
    removed.push(z.kind);
  }
  if (a.truncateTo < b.byteLength) {
    removed.push('TRAILING');
    warnings.push(`${format.toUpperCase()}: dropped ${b.byteLength - a.truncateTo} trailing byte(s) after the segment`);
  }
  if (a.chaptersPresent) {
    warnings.push(`${format.toUpperCase()}: chapters removed with the metadata (names are metadata here)`);
  }
  return ok({ bytes: out, removed, warnings });
}
