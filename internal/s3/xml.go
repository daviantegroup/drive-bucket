package s3

import "encoding/xml"

const s3XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/"

type xmlError struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId,omitempty"`
}

type listAllMyBucketsResult struct {
	XMLName xml.Name        `xml:"ListAllMyBucketsResult"`
	Xmlns   string          `xml:"xmlns,attr"`
	Owner   bucketOwner     `xml:"Owner"`
	Buckets []bucketSummary `xml:"Buckets>Bucket"`
}

type bucketOwner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type bucketSummary struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

type listBucketResult struct {
	XMLName               xml.Name        `xml:"ListBucketResult"`
	Xmlns                 string          `xml:"xmlns,attr"`
	Name                  string          `xml:"Name"`
	Prefix                string          `xml:"Prefix"`
	Marker                *string         `xml:"Marker,omitempty"`
	NextMarker            string          `xml:"NextMarker,omitempty"`
	Delimiter             string          `xml:"Delimiter,omitempty"`
	EncodingType          string          `xml:"EncodingType,omitempty"`
	KeyCount              *int            `xml:"KeyCount,omitempty"`
	MaxKeys               int             `xml:"MaxKeys"`
	IsTruncated           bool            `xml:"IsTruncated"`
	StartAfter            string          `xml:"StartAfter,omitempty"`
	ContinuationToken     string          `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string          `xml:"NextContinuationToken,omitempty"`
	Contents              []objectSummary `xml:"Contents"`
	CommonPrefixes        []commonPrefix  `xml:"CommonPrefixes"`
}

type versioningConfigurationResult struct {
	XMLName xml.Name `xml:"VersioningConfiguration"`
	Xmlns   string   `xml:"xmlns,attr"`
}

type locationConstraintResult struct {
	XMLName xml.Name `xml:"LocationConstraint"`
	Xmlns   string   `xml:"xmlns,attr"`
	Region  string   `xml:",chardata"`
}

type deleteObjectsRequest struct {
	XMLName xml.Name           `xml:"Delete"`
	Objects []deleteObjectItem `xml:"Object"`
	Quiet   bool               `xml:"Quiet"`
}

type deleteObjectItem struct {
	Key string `xml:"Key"`
}

type deleteObjectError struct {
	Key     string `xml:"Key"`
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

type deleteObjectsResult struct {
	XMLName xml.Name            `xml:"DeleteResult"`
	Xmlns   string              `xml:"xmlns,attr"`
	Deleted []deleteObjectItem  `xml:"Deleted,omitempty"`
	Errors  []deleteObjectError `xml:"Error,omitempty"`
}

type copyObjectResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	LastModified string   `xml:"LastModified"`
	ETag         string   `xml:"ETag"`
}

type copyPartResult struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	Xmlns        string   `xml:"xmlns,attr"`
	LastModified string   `xml:"LastModified"`
	ETag         string   `xml:"ETag"`
}

type objectSummary struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type commonPrefix struct {
	Prefix string `xml:"Prefix"`
}

type initiateMultipartUploadResult struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadID string   `xml:"UploadId"`
}

type completeMultipartUploadRequest struct {
	XMLName xml.Name        `xml:"CompleteMultipartUpload"`
	Parts   []completedPart `xml:"Part"`
}

type completedPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

type completeMultipartUploadResult struct {
	XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
	Xmlns    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

type listMultipartUploadsResult struct {
	XMLName            xml.Name                 `xml:"ListMultipartUploadsResult"`
	Xmlns              string                   `xml:"xmlns,attr"`
	Bucket             string                   `xml:"Bucket"`
	KeyMarker          string                   `xml:"KeyMarker"`
	UploadIdMarker     string                   `xml:"UploadIdMarker"`
	NextKeyMarker      string                   `xml:"NextKeyMarker,omitempty"`
	NextUploadIdMarker string                   `xml:"NextUploadIdMarker,omitempty"`
	Prefix             string                   `xml:"Prefix,omitempty"`
	Delimiter          string                   `xml:"Delimiter,omitempty"`
	EncodingType       string                   `xml:"EncodingType,omitempty"`
	MaxUploads         int                      `xml:"MaxUploads"`
	IsTruncated        bool                     `xml:"IsTruncated"`
	Uploads            []multipartUploadSummary `xml:"Upload"`
	CommonPrefixes     []commonPrefix           `xml:"CommonPrefixes"`
}

type multipartUploadSummary struct {
	Key          string `xml:"Key"`
	UploadID     string `xml:"UploadId"`
	StorageClass string `xml:"StorageClass"`
	Initiated    string `xml:"Initiated"`
}

type listPartsResult struct {
	XMLName              xml.Name               `xml:"ListPartsResult"`
	Xmlns                string                 `xml:"xmlns,attr"`
	Bucket               string                 `xml:"Bucket"`
	Key                  string                 `xml:"Key"`
	UploadID             string                 `xml:"UploadId"`
	StorageClass         string                 `xml:"StorageClass"`
	PartNumberMarker     int                    `xml:"PartNumberMarker"`
	NextPartNumberMarker int                    `xml:"NextPartNumberMarker,omitempty"`
	MaxParts             int                    `xml:"MaxParts"`
	EncodingType         string                 `xml:"EncodingType,omitempty"`
	IsTruncated          bool                   `xml:"IsTruncated"`
	Parts                []multipartPartSummary `xml:"Part"`
}

type multipartPartSummary struct {
	PartNumber   int    `xml:"PartNumber"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
}
