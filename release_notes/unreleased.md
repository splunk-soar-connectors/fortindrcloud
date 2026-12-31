# Features

* Run FortiNDR Cloud on Python 3.13 with Splunk SOAR 7.0.0 or later.

* Add the Python 3.13 Linux ARM64 regex wheel for FortiNDR Cloud.

# Bug Fixes

* Fix nested event processing on Python 3.13 and handle detections with missing rule metadata.
* Bundle the Fortinet Python client and its AWS SDK dependencies so the connector can import at startup.
* Fix detection polling when event enrichment is disabled or a rule omits an attack ID.
* Preserve the initial polling window on retries and keep polling checkpoints unchanged when a history request or detection save fails.
* Reject malformed API tokens and keep Fortinet HTTP response bodies and transport request details out of error messages.
* Bound historical polling work per run and preserve delivery when tied detections reorder in a window that fits one API page.
* Historical windows larger than the 10,000-detection API page limit still use offsets when they cannot be split by time. Changing results can cause omissions across those pages.
* Return action failures to SOAR and report Get Devices API errors.
* Keep detection identifiers and storage error details out of polling failure messages.
* Deliver detections without a rules list and use medium SOAR severity when rule severity is absent.
