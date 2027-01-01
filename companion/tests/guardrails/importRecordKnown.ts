export type Law =
  | "time"
  | "layout"
  | "order"
  | "utf16"
  | "malformed"
  | "identity"
  | "hostNames"
  | "words"
  | "accounting"
  | "detection"
  | "cap";

/**
 * The samples that break a law today, by sample id. "DEFECT, open" marks one that should be fixed; the
 * others are how the format or the product is meant to work. importRecordLaws.test.ts fails on an entry
 * whose sample keeps the law, so nothing stays here once fixed.
 */
export const KNOWN: Partial<Record<Law, Record<string, string>>> = {
  time: {
    diskimagelog:
      "DEFECT, open: the time stays as the tool writes it, and a log with none gets the time of the import",
    cloudsnapshot:
      "an export of settings: the row is the state seen at collection (file name, else import time)",
    exporterflow:
      "DEFECT, open: nfdump writes no zone and the importer reads the server's local zone, not UTC",
    macfsevent: "the record gives a day only (approx_dates_plus_minus_one_day)",
  },
  layout: {
    diskimagelog: "the row names the log by a hash of its bytes, so a re-saved log reads as another",
  },
  order: {
    leapp: "the description lists the columns in the file's order",
    macfsevent: "the header must be the tool's own, in its order",
    sqliterowstate: "the header must be the tool's own, in its order",
  },
  malformed: {
    azurestoragelog: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    bulkextractorcarved:
      'DEFECT, open: one bad row among the first makes the whole file "not a feature file"',
    chainsaw: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    cloudsnapshot: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    crowdstrike: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    cybertriage: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    ecar: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    gcpflowlog: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    gws: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    journald: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    k8s: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    network: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    osquery: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    rclone: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    sysdig: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    velociraptor: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
    wazuh: "DEFECT, open: a line or element it cannot read is dropped with no count and no note",
  },
  identity: {
    auditd: "grouped into one counted row; the key leaves out the process id",
    azuretraffic: "the flow key is the addresses and network; the VM name annotates its address",
    cybertriage: "grouped into one counted row; the key leaves out the command line and the process id",
    evtxxml: "grouped into one counted row; the key leaves out the image hash",
    gcpflowlog: "the flow key is the addresses and network; the VM name annotates its address",
    hayabusa: "grouped into one counted row; the key leaves out the Details text",
    macos: "DEFECT, open: every message of one program is one row, whatever it says",
    osquery: "grouped into one counted row; the key leaves out the process id",
    panos: "grouped into one counted row; the key leaves out the user",
    socrates: "two matches on one file are one row that names both rules",
    sysdig: "DEFECT, open: alerts of one rule are one row whatever the address and user",
    syslog: "grouped into one counted row; the key leaves out the process id",
    thor: "grouped into one counted row by host, module, message, process and rule; the key leaves out the rest",
    velociraptor: "grouped into one counted row; the key leaves out the process id",
    wazuh: "grouped into one counted row; the key leaves out the source address",
  },
  hostNames: {
    azuretraffic: "the flow key is the addresses and network; the VM name annotates its address",
    gcpflowlog: "the flow key is the addresses and network; the VM name annotates its address",
  },
  accounting: {
    socrates: "rules matching one file merge into one row, which carries no count",
  },
};
