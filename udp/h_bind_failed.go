package udp

import "time"

func (l *Link[T]) bindResult(err error) {
	if err != nil {
		l.bindFailedAt.Store(time.Now().UnixNano())
	} else {
		l.bindFailedAt.Store(0)
	}
}

// BindFailedAt is when the sockets of a link that is to run could not be opened; zero while it runs, or is not
// to. Start or Rebind tries again: nothing in the link does.
func (l *Link[T]) BindFailedAt() time.Time {
	failedAt := l.bindFailedAt.Load()
	if failedAt == 0 {
		return time.Time{}
	}
	return time.Unix(0, failedAt)
}
