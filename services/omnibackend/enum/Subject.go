package enum

type Subject string

const (
	LAYOUT     Subject = "Layout"
	VIDEO      Subject = "Video"
	LOGS       Subject = "Logs"
	FILESYSTEM Subject = "Filesystem"
	TRAFFIC    Subject = "Traffic"
	USERS      Subject = "User"
)
