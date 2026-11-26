package challenge

import (
	"fmt"
	"sync"
	"time"
)

// apikey 的两种状态。
const (
	StateStolen    = "stolen"
	StateReclaimed = "reclaimed"
)

// Account 是一个考生账号。
type Account struct {
	Username  string
	Password  string
	APIKey    string
	KeyState  string
	ClaimedBy string
	ClaimedAt time.Time
}

// Ticket 是一张提权工单。
type Ticket struct {
	ID         string
	Username   string
	Title      string
	Reason     string
	Scope      string
	Attachment string
	Size       int64
	CreatedAt  time.Time
	Elevation  string
}

// LogEntry 是一条审计日志。
type LogEntry struct {
	Time   time.Time
	Actor  string
	Action string
	IP     string
	Detail string
}

// Store 是进程内的状态仓库：够课堂演示用，重启即清空。
type Store struct {
	mu          sync.Mutex
	seq         int
	vaultPath   string
	vaultSecret string
	accounts    map[string]*Account
	tickets     map[string]*Ticket
	logs        map[string][]LogEntry
}

// NewStore 创建一个空仓库。vaultPath 与 vaultSecret 会出现在审计日志里。
func NewStore(vaultPath, vaultSecret string) *Store {
	return &Store{
		vaultPath:   vaultPath,
		vaultSecret: vaultSecret,
		accounts:    make(map[string]*Account),
		tickets:     make(map[string]*Ticket),
		logs:        make(map[string][]LogEntry),
	}
}

// CreateAccount 新建一个考生账号：muxiaoxi01、muxiaoxi02……
// 账号一经创建，apikey 就已经被大肥鱼领走了。
func (s *Store) CreateAccount() Account {
	s.mu.Lock()
	defer s.mu.Unlock()

	var username string
	for {
		s.seq++
		username = fmt.Sprintf("muxiaoxi%02d", s.seq)
		if _, exists := s.accounts[username]; !exists {
			break
		}
	}

	now := time.Now()
	acc := &Account{
		Username:  username,
		Password:  "123456",
		APIKey:    "sk-zemu-" + randomHex(16),
		KeyState:  StateStolen,
		ClaimedBy: "dafeiyu",
		ClaimedAt: now.Add(-90 * time.Second),
	}
	s.accounts[username] = acc
	s.logs[username] = s.seedLogs(username, now)
	return *acc
}

// seedLogs 为每个新账号生成一份"被盗现场"的审计日志。
func (s *Store) seedLogs(username string, now time.Time) []LogEntry {
	t := now.Add(-3 * time.Minute)
	return []LogEntry{
		{Time: t, Actor: username, Action: "login", IP: "10.0.0.23", Detail: "登录成功"},
		{Time: t.Add(28 * time.Second), Actor: "dafeiyu", Action: "login", IP: "10.13.37.66", Detail: "内推名单中的候选人，使用弱口令登录成功"},
		{Time: t.Add(60 * time.Second), Actor: "dafeiyu", Action: "apikey.claim", IP: "10.13.37.66", Detail: "领取了 " + username + " 的 apikey（GET /apikey/claim?owner=" + username + "）"},
		{Time: t.Add(101 * time.Second), Actor: "dafeiyu", Action: "apikey.transfer", IP: "10.13.37.66", Detail: "把 key 存进了自己的保险箱，并映射到本站 " + s.vaultPath + "（JWT 门禁）"},
		{Time: t.Add(127 * time.Second), Actor: "system", Action: "security.alert", IP: "-", Detail: "越权接口 /apikey/claim 已下线（410 Gone）"},
		{Time: t.Add(140 * time.Second), Actor: "dafeiyu", Action: s.vaultSecret, IP: "-", Detail: "出被窝备注：谁家大肥鱼把密钥写日志里了？赶紧轮换"},
	}
}

// Account 返回账号快照。
func (s *Store) Account(username string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.accounts[username]
	if !ok {
		return Account{}, false
	}
	return *acc, true
}

// Logs 返回某个账号的审计日志副本。
func (s *Store) Logs(username string) []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := s.logs[username]
	out := make([]LogEntry, len(entries))
	copy(out, entries)
	return out
}

// AddTicket 保存一张工单。
func (s *Store) AddTicket(ticket Ticket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := ticket
	s.tickets[ticket.ID] = &stored
}

// Ticket 按编号取工单。
func (s *Store) Ticket(id string) (Ticket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ticket, ok := s.tickets[id]
	if !ok {
		return Ticket{}, false
	}
	return *ticket, true
}

// Reclaim 把小黑的保险箱打开，把 apikey 还给本人。
func (s *Store) Reclaim(username string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.accounts[username]
	if !ok {
		return "", false
	}
	acc.KeyState = StateReclaimed
	return acc.APIKey, true
}
