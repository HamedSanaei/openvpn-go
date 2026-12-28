package tunnel

// MSSFix limits the existing TCP MSS option on SYN and SYN-ACK packets in
// both directions. The zero value leaves packets unchanged.
type MSSFix struct {
	Mode MSSMode
	Max  int // Byte ceiling in the units selected by Mode.
}

// MSSMode selects which headers an MSSFix ceiling includes.
type MSSMode uint8

const (
	MSSDisabled MSSMode = iota // Max must be zero.
	MSSPayload                 // OpenVPN UDP payload, including data framing.
	MSSMTU                     // Outer IP packet, including IP and UDP headers.
	MSSFixed                   // Inner IP packet, independent of encapsulation.
)
