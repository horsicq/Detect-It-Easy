# ZIP Class Reference.

* You could use all functions from Binary class but with ZIP prefix (Binary.compareEP -> ZIP.compareEP)

**bool isArchiveRecordPresent(QString sArchiveRecord)**

```
```



**`QString getArchiveXmlFields(QString member, QString namespaceUri, QString parentPath, QString fields)`** reads selected direct child text fields from one ZIP member and returns a JSON object string. A member starting with a dot selects a unique case-insensitive filename suffix. Other member names match exactly. It returns an empty string for ambiguity, encrypted or unsupported members, malformed XML, invalid CRC or size limits. Compressed and expanded data are each limited to 4 MiB. DTDs are rejected. See `Binary.getXmlFields` for XML paths and fields.
