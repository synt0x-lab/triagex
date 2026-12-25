package finding

// SetExportBatchSize makes the export batches of s smaller, so that tests with a few
// findings read several batches. Call it before s is used.
func SetExportBatchSize(s *Service, n int) { s.exportBatch = n }
