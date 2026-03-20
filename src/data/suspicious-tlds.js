// ShieldGuard — Suspicious TLD list
// These TLDs are disproportionately used for phishing/spam

const SUSPICIOUS_TLDS = [
  ".xyz",
  ".tk",
  ".ml",
  ".ga",
  ".cf",
  ".gq",
  ".se",
  ".top",
  ".site",
  ".me",
  ".buzz",
  ".club",
  ".work",
  ".date",
  ".stream",
  ".download",
  ".racing",
  ".win",
  ".bid",
  ".loan",
  ".trade",
  ".webcam",
  ".party",
  ".science",
  ".cricket",
  ".faith",
  ".review",
  ".accountant",
  ".click",
  ".link",
  ".gdn",
  ".mom",
  ".icu",
  ".rest",
  ".surf",
  ".monster",
  ".cyou",
  ".cfd",
  ".sbs",
  ".quest",
];

Object.freeze(SUSPICIOUS_TLDS);

export default SUSPICIOUS_TLDS;
