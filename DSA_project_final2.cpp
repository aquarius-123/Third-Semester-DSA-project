#include <iostream>
#include <string>
#include <cctype>
#include <cstdlib>
#include <regex>
#include <vector>
#include <limits>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <random>
#include <ctime>

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

using namespace std;

// Files jahan data save hota hai (program ke folder mein ban jati hain)
const string STUDENT_FILE = "students.txt";
const string REQUEST_FILE = "requests.txt";
const string HISTORY_FILE = "request_history.txt";   // har user ki requests ka status
const string UNDO_FILE = "undo.txt";                 // delete undo stack (program band hone par bhi bacha rehta hai)
const string USER_FILE = "users.txt";

// Default admin ka password. Isse pehli login par badalna lazmi hai
const string DEFAULT_ADMIN_PASSWORD = "admin123";

// ======================= Chhote helper functions =======================

// Agar input band ho jaye (Ctrl+Z / Ctrl+D) to loops hamesha ke liye na atkein
void exitIfInputClosed() {
    if (cin.eof()) {
        cout << "\nInput closed. Exiting.\n";
        exit(0);
    }
}

void clearLine() {
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

string toLower(string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

string toUpper(string s) {
    for (char& c : s) c = (char)toupper((unsigned char)c);
    return s;
}

string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

string fmt2(double v) {
    ostringstream o;
    o << fixed << setprecision(2) << v;
    return o.str();
}

// Poori line padhta hai (spaces ke saath), aage peeche ke spaces hata deta hai
string readLine(const string& prompt) {
    string s;
    cout << prompt;
    if (!getline(cin, s)) {
        cout << "\nInput closed. Exiting.\n";
        exit(0);
    }
    return trim(s);
}

// ======================= SHA-256 (password hashing) =======================
typedef unsigned int u32;

static const u32 SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline u32 rotr(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }

// Kisi bhi string ka SHA-256 (64 hex characters)
string sha256(const string& msg) {
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    string data = msg;
    unsigned long long bitLen = (unsigned long long)msg.size() * 8;
    data += (char)0x80;
    while (data.size() % 64 != 56) data += (char)0;
    for (int i = 7; i >= 0; i--) data += (char)((bitLen >> (i * 8)) & 0xff);

    for (size_t chunk = 0; chunk < data.size(); chunk += 64) {
        u32 w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((u32)(unsigned char)data[chunk + i * 4] << 24) |
                   ((u32)(unsigned char)data[chunk + i * 4 + 1] << 16) |
                   ((u32)(unsigned char)data[chunk + i * 4 + 2] << 8) |
                   ((u32)(unsigned char)data[chunk + i * 4 + 3]);
        }
        for (int i = 16; i < 64; i++) {
            u32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            u32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        u32 a = h[0], b = h[1], c = h[2], d = h[3];
        u32 e = h[4], f = h[5], g = h[6], hh = h[7];

        for (int i = 0; i < 64; i++) {
            u32 S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = hh + S1 + ch + SHA_K[i] + w[i];
            u32 S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            u32 maj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    ostringstream out;
    for (int i = 0; i < 8; i++) out << hex << setw(8) << setfill('0') << h[i];
    return out.str();
}

// Har user ka apna random salt (16 hex characters)
string generateSalt() {
    static mt19937 gen((unsigned)random_device{}() ^ (unsigned)time(NULL));
    const char* hexChars = "0123456789abcdef";
    string salt;
    for (int i = 0; i < 16; i++) salt += hexChars[gen() % 16];
    return salt;
}

// Salt + password ko 1000 dafa hash karta hai (brute-force ko slow karne ke liye)
string hashPassword(const string& password, const string& salt) {
    string h = sha256(salt + password);
    for (int i = 0; i < 1000; i++) h = sha256(h + salt + password);
    return h;
}

// Naya scheme: username aur ROLE bhi hash mein shamil hain.
// Agar koi users.txt mein 'U' ko 'A' kar de to hash match nahi karega aur login fail ho jayega.
string hashPasswordBound(const string& password, const string& salt,
                         const string& username, char role) {
    return hashPassword(password, salt + "|" + username + "|" + string(1, role));
}

// ======================= Student =======================
// Tamam input functions: "0" likhne par cancel ho jate hain aur false return karte hain.
// (CGPA 0 chahiye to "0.0" likhein.)
class Student {
private:
    string name;
    string rollNumber;
    double cgpa;
    int semester;

    bool readName() {
        while (true) {
            name = readLine("Enter name (0 to cancel): ");
            if (name == "0") return false;
            if (name.empty()) {
                cout << "Name is required!\n";
                continue;
            }
            bool ok = true;
            for (char c : name)
                if (!isalpha((unsigned char)c) && c != ' ')
                    ok = false;
            if (!ok) {
                cout << "Letters and spaces only!\n";
                continue;
            }
            return true;
        }
    }

    bool readRollNumber() {
        regex pattern(R"(\d{2}K-\d{4})");
        while (true) {
            string r = toUpper(readLine("Enter roll number (XXK-XXXX, 0 to cancel): "));
            if (r == "0") return false;
            if (regex_match(r, pattern)) {
                rollNumber = r;
                return true;
            }
            cout << "Invalid format! Must be like 23K-1234.\n";
        }
    }

    bool readCGPA() {
        while (true) {
            string t = readLine("Enter CGPA (0 to cancel; type 0.0 for a zero CGPA): ");
            if (t == "0") return false;
            try {
                size_t pos = 0;
                double v = stod(t, &pos);
                if (pos == t.size() && v >= 0.0 && v <= 4.0) {
                    cgpa = v;
                    return true;
                }
            } catch (...) {}
            cout << "CGPA must be a number between 0.0 and 4.0!\n";
        }
    }

    bool readSemester() {
        while (true) {
            string t = readLine("Enter semester (1-8, 0 to cancel): ");
            if (t == "0") return false;
            try {
                size_t pos = 0;
                int v = stoi(t, &pos);
                if (pos == t.size() && v >= 1 && v <= 8) {
                    semester = v;
                    return true;
                }
            } catch (...) {}
            cout << "Semester must be a number between 1 and 8!\n";
        }
    }

public:
    Student() {
        name = "";
        rollNumber = "";
        cgpa = 0.0;
        semester = 0;
    }

    Student(string n, string r, double c, int s) {
        name = n;
        rollNumber = r;
        cgpa = c;
        semester = s;
    }

    // Naya student: saari details. false = user ne cancel kar diya
    bool inputStudent() {
        return readName() && readRollNumber() && readCGPA() && readSemester();
    }

    // Update: roll number nahi badalta. false = cancel
    bool updateInput() {
        return readName() && readCGPA() && readSemester();
    }

    // Grade store nahi hota, har dafa CGPA se nikalta hai
    char getGrade() const {
        if (cgpa >= 3.67) return 'A';
        if (cgpa >= 3.00) return 'B';
        if (cgpa >= 2.00) return 'C';
        if (cgpa >= 1.00) return 'D';
        return 'F';
    }

    string getName() const { return name; }
    string getRollNumber() const { return rollNumber; }
    double getCGPA() const { return cgpa; }
    int getSemester() const { return semester; }

    void setName(string n) { name = n; }
    void setCGPA(double c) { cgpa = c; }
    void setSemester(int s) { semester = s; }

    void display() const {
        cout << name << " | " << rollNumber << " | CGPA: " << fmt2(cgpa)
             << " | Semester: " << semester << " | Grade: " << getGrade() << endl;
    }
};

// ---- File ki ek line <-> Student (BST, AdmissionQueue aur undo Stack sab use karte hain) ----
// Format:  name|rollNumber|cgpa|semester
void writeStudentLine(ofstream& out, const Student& s) {
    out << s.getName() << "|" << s.getRollNumber() << "|"
        << setprecision(10) << s.getCGPA() << "|" << s.getSemester() << "\n";
}

bool parseStudentLine(const string& line, Student& out) {
    stringstream ss(line);
    string name, roll, c, sem;
    if (!getline(ss, name, '|') || !getline(ss, roll, '|') ||
        !getline(ss, c, '|') || !getline(ss, sem))
        return false;
    try {
        out = Student(name, roll, stod(c), stoi(sem));
    } catch (...) {
        return false;
    }
    return true;
}

// ======================= Merge Sort (library ke baghair) =======================
// mode: 1 = CGPA zyada se kam, 2 = CGPA kam se zyada, 3 = naam A se Z
// true = a ko b se pehle aana chahiye
bool comesBefore(const Student& a, const Student& b, int mode) {
    if (mode == 1) return a.getCGPA() > b.getCGPA();
    if (mode == 2) return a.getCGPA() < b.getCGPA();
    return toLower(a.getName()) < toLower(b.getName());
}

// v[lo..hi) ko sort karta hai. Aadhe aadhe hisse karta hai, phir merge.
// Stable hai: barabar wale apne purane (roll number) order mein rehte hain,
// kyunke barabar hone par hamesha left wala pehle liya jata hai.
void mergeSort(vector<Student>& v, vector<Student>& tmp, int lo, int hi, int mode) {
    if (hi - lo < 2) return;
    int mid = lo + (hi - lo) / 2;
    mergeSort(v, tmp, lo, mid, mode);
    mergeSort(v, tmp, mid, hi, mode);

    int i = lo, j = mid, k = lo;
    while (i < mid && j < hi) {
        if (comesBefore(v[j], v[i], mode)) tmp[k++] = v[j++];   // right strictly pehle aaye to hi lo
        else tmp[k++] = v[i++];
    }
    while (i < mid) tmp[k++] = v[i++];
    while (j < hi) tmp[k++] = v[j++];
    for (k = lo; k < hi; k++) v[k] = tmp[k];
}

// ======================= Node =======================
class Node {
private:
    Student data;
    Node* left;
    Node* right;
    Node* next;   // Stack ke liye

public:
    Node(Student s) {
        data = s;
        left = right = next = NULL;
    }

    Node* getLeft() { return left; }
    Node* getRight() { return right; }
    Node* getNext() { return next; }
    Student getData() { return data; }

    void setData(Student s) { data = s; }
    void setLeft(Node* l) { left = l; }
    void setRight(Node* r) { right = r; }
    void setNext(Node* n) { next = n; }
};

// ======================= Stack (undo delete) =======================
class Stack {
private:
    Node* top;

public:
    Stack() : top(NULL) {}

    ~Stack() {
        while (top != NULL) {
            Node* t = top;
            top = top->getNext();
            delete t;
        }
    }

    void push(Student s) {
        Node* n = new Node(s);
        n->setNext(top);
        top = n;
    }

    bool pop(Student& out) {
        if (top == NULL) return false;
        Node* t = top;
        out = t->getData();
        top = top->getNext();
        delete t;
        return true;
    }

    bool isEmpty() { return top == NULL; }

    // ---- File handling: top se bottom tak likhta hai ----
    bool saveToFile(const string& filename) {
        ofstream out(filename.c_str());
        if (!out) return false;
        for (Node* cur = top; cur != NULL; cur = cur->getNext())
            writeStudentLine(out, cur->getData());
        return true;
    }

    // File mein pehli line = top. Isliye ulte order mein push karte hain
    // taake load ke baad bhi wohi order rahe.
    int loadFromFile(const string& filename) {
        ifstream in(filename.c_str());
        if (!in) return 0;
        vector<Student> items;
        string line;
        while (getline(in, line)) {
            if (line.empty()) continue;
            Student s;
            if (parseStudentLine(line, s)) items.push_back(s);
        }
        for (size_t i = items.size(); i > 0; i--) push(items[i - 1]);
        return (int)items.size();
    }
};

// ======================= Binary Search Tree =======================
class BinarySearchTree {
private:
    Node* root;
    Stack stack;

    Node* insertHelper(Node* node, Student s, bool& inserted) {
        if (node == NULL) {
            inserted = true;
            return new Node(s);
        }
        if (s.getRollNumber() < node->getData().getRollNumber()) {
            node->setLeft(insertHelper(node->getLeft(), s, inserted));
        }
        else if (s.getRollNumber() > node->getData().getRollNumber()) {
            node->setRight(insertHelper(node->getRight(), s, inserted));
        }
        return node;
    }

    Node* searchHelper(Node* node, string rollNumber) {
        if (node == NULL) return NULL;
        if (node->getData().getRollNumber() == rollNumber) return node;
        if (rollNumber < node->getData().getRollNumber())
            return searchHelper(node->getLeft(), rollNumber);
        return searchHelper(node->getRight(), rollNumber);
    }

    Node* minValueNode(Node* node) {
        while (node->getLeft() != NULL)
            node = node->getLeft();
        return node;
    }

    Node* deleteHelper(Node* node, string rollNumber) {
        if (node == NULL) return NULL;

        if (rollNumber < node->getData().getRollNumber())
            node->setLeft(deleteHelper(node->getLeft(), rollNumber));
        else if (rollNumber > node->getData().getRollNumber())
            node->setRight(deleteHelper(node->getRight(), rollNumber));
        else {
            if (node->getLeft() == NULL) {
                Node* temp = node->getRight();
                delete node;
                return temp;
            }
            if (node->getRight() == NULL) {
                Node* temp = node->getLeft();
                delete node;
                return temp;
            }
            Node* temp = minValueNode(node->getRight());
            node->setData(temp->getData());
            node->setRight(deleteHelper(node->getRight(), temp->getData().getRollNumber()));
        }
        return node;
    }

    void inOrderHelper(Node* node) {
        if (node != NULL) {
            inOrderHelper(node->getLeft());
            node->getData().display();
            inOrderHelper(node->getRight());
        }
    }

    // Saare students roll number ke order mein vector mein daalta hai (sorting ke liye)
    void collectHelper(Node* node, vector<Student>& out) {
        if (node != NULL) {
            collectHelper(node->getLeft(), out);
            out.push_back(node->getData());
            collectHelper(node->getRight(), out);
        }
    }

    void destroyHelper(Node* node) {
        if (node != NULL) {
            destroyHelper(node->getLeft());
            destroyHelper(node->getRight());
            delete node;
        }
    }

    // ---- Statistics ----
    void gradeWiseCountHelper(Node* node, int counts[5]) {
        if (node != NULL) {
            gradeWiseCountHelper(node->getLeft(), counts);
            char g = node->getData().getGrade();
            int idx = (g == 'F') ? 4 : (g - 'A');   // 'F' - 'A' = 5 hota, array se bahar!
            counts[idx]++;
            gradeWiseCountHelper(node->getRight(), counts);
        }
    }

    void topStudentHelper(Node* node, Student top[3], int& found) {
        if (node != NULL) {
            topStudentHelper(node->getLeft(), top, found);

            Student s = node->getData();
            if (found < 3 || s.getCGPA() > top[2].getCGPA()) {
                int pos = (found < 3) ? found : 2;
                top[pos] = s;
                if (found < 3) found++;
                while (pos > 0 && top[pos].getCGPA() > top[pos - 1].getCGPA()) {
                    swap(top[pos], top[pos - 1]);
                    pos--;
                }
            }

            topStudentHelper(node->getRight(), top, found);
        }
    }

    void semesterAverageHelper(Node* node, double sum[9], int cnt[9]) {
        if (node != NULL) {
            semesterAverageHelper(node->getLeft(), sum, cnt);
            int sem = node->getData().getSemester();
            if (sem >= 1 && sem <= 8) {
                sum[sem] += node->getData().getCGPA();
                cnt[sem]++;
            }
            semesterAverageHelper(node->getRight(), sum, cnt);
        }
    }

    // Total students aur CGPA ka sum
    void summaryHelper(Node* node, int& cnt, double& sum) {
        if (node != NULL) {
            summaryHelper(node->getLeft(), cnt, sum);
            cnt++;
            sum += node->getData().getCGPA();
            summaryHelper(node->getRight(), cnt, sum);
        }
    }

    // ---- Filters ----
    // mode: 1 = naam mein text aaye, 2 = CGPA lo se hi ke darmiyan,
    //       3 = CGPA lo se ZYADA (strictly), 4 = semester barabar
    void filterHelper(Node* node, int mode, const string& text,
                      double lo, double hi, int sem, int& count) {
        if (node == NULL) return;
        filterHelper(node->getLeft(), mode, text, lo, hi, sem, count);

        Student s = node->getData();
        bool match = false;
        if (mode == 1) match = toLower(s.getName()).find(text) != string::npos;
        else if (mode == 2) match = s.getCGPA() >= lo && s.getCGPA() <= hi;
        else if (mode == 3) match = s.getCGPA() > lo;
        else if (mode == 4) match = s.getSemester() == sem;
        if (match) {
            s.display();
            count++;
        }

        filterHelper(node->getRight(), mode, text, lo, hi, sem, count);
    }

    void printFilterResult(int count) {
        if (count == 0) cout << "No matching students found.\n";
        else cout << count << " student(s) found.\n";
    }

    // ---- File: preorder mein save, taake load par tree ki shakal wohi bane ----
    void saveHelper(Node* node, ofstream& out) {
        if (node != NULL) {
            writeStudentLine(out, node->getData());
            saveHelper(node->getLeft(), out);
            saveHelper(node->getRight(), out);
        }
    }

public:
    BinarySearchTree() { root = NULL; }
    ~BinarySearchTree() { destroyHelper(root); }

    // false agar roll number pehle se mojood hai (duplicate)
    bool insert(Student s) {
        bool inserted = false;
        root = insertHelper(root, s, inserted);
        return inserted;
    }

    bool search(string rollNumber, Student& out) {
        Node* n = searchHelper(root, rollNumber);
        if (n == NULL) return false;
        out = n->getData();
        return true;
    }

    bool exists(string rollNumber) {
        return searchHelper(root, rollNumber) != NULL;
    }

    // Roll number wohi rehna chahiye, baqi details badal sakti hain
    bool update(string rollNumber, Student updated) {
        Node* n = searchHelper(root, rollNumber);
        if (n == NULL) return false;
        n->setData(updated);
        return true;
    }

    // Pehle student ko stack mein save karta hai, phir tree se delete
    bool deleteStudent(string rollNumber) {
        Node* n = searchHelper(root, rollNumber);
        if (n == NULL) return false;
        stack.push(n->getData());
        root = deleteHelper(root, rollNumber);
        return true;
    }

    // 1 = wapas aa gaya, 0 = undo ke liye kuch nahi, -1 = roll number pehle se mojood tha
    int undoDelete() {
        Student s;
        if (!stack.pop(s)) return 0;
        return insert(s) ? 1 : -1;
    }

    bool hasUndo() { return !stack.isEmpty(); }
    bool isEmpty() { return root == NULL; }

    void display() {
        if (root == NULL) {
            cout << "No records found.\n";
            return;
        }
        inOrderHelper(root);
    }

    // ---- Sorting ----
    // mode: 1 = CGPA zyada se kam, 2 = CGPA kam se zyada, 3 = naam A se Z
    // Apna merge sort use hota hai (O(n log n)), barabar wale roll number ke order mein rehte hain
    void displaySorted(int mode) {
        if (root == NULL) {
            cout << "No records found.\n";
            return;
        }
        vector<Student> v;
        collectHelper(root, v);
        vector<Student> tmp(v.size());
        mergeSort(v, tmp, 0, (int)v.size(), mode);
        for (size_t i = 0; i < v.size(); i++) v[i].display();
    }

    // ---- Statistics ----
    void showSummary() {
        int cnt = 0;
        double sum = 0;
        summaryHelper(root, cnt, sum);
        cout << "Total students: " << cnt << endl;
        if (cnt > 0) cout << "Average CGPA: " << fmt2(sum / cnt) << endl;
    }

    void gradeWiseCount() {
        int counts[5] = {0, 0, 0, 0, 0};
        gradeWiseCountHelper(root, counts);
        const char labels[5] = {'A', 'B', 'C', 'D', 'F'};
        for (int i = 0; i < 5; i++)
            cout << "Grade " << labels[i] << ": " << counts[i] << endl;
    }

    void showTopStudents() {
        Student top[3];
        int found = 0;
        topStudentHelper(root, top, found);
        if (found == 0) {
            cout << "No records found.\n";
            return;
        }
        for (int i = 0; i < found; i++) {
            cout << (i + 1) << ". ";
            top[i].display();
        }
    }

    void showSemesterAverages() {
        double sum[9] = {0};
        int cnt[9] = {0};
        semesterAverageHelper(root, sum, cnt);
        bool any = false;
        for (int s = 1; s <= 8; s++) {
            if (cnt[s] > 0) {
                cout << "Semester " << s << ": " << fmt2(sum[s] / cnt[s])
                     << " (" << cnt[s] << " students)" << endl;
                any = true;
            }
        }
        if (!any) cout << "No records found.\n";
    }

    // ---- Filters ----
    void filterByName(string text) {
        int count = 0;
        filterHelper(root, 1, toLower(text), 0, 0, 0, count);
        printFilterResult(count);
    }

    void filterByCGPA(double lo, double hi) {
        int count = 0;
        filterHelper(root, 2, "", lo, hi, 0, count);
        printFilterResult(count);
    }

    void filterCGPAAbove(double value) {
        int count = 0;
        filterHelper(root, 3, "", value, 0, 0, count);
        printFilterResult(count);
    }

    void filterBySemester(int semester) {
        int count = 0;
        filterHelper(root, 4, "", 0, 0, semester, count);
        printFilterResult(count);
    }

    // ---- File handling ----
    bool saveToFile(const string& filename) {
        ofstream out(filename.c_str());
        if (!out) return false;
        saveHelper(root, out);
        return true;
    }

    // Kitne students load hue wo wapas karta hai
    int loadFromFile(const string& filename) {
        ifstream in(filename.c_str());
        if (!in) return 0;
        string line;
        int count = 0;
        while (getline(in, line)) {
            if (line.empty()) continue;
            Student s;
            if (parseStudentLine(line, s) && insert(s)) count++;
        }
        return count;
    }

    // Undo stack ki file (delete history program band hone par bhi bachti hai)
    bool saveUndoToFile(const string& filename) { return stack.saveToFile(filename); }
    int loadUndoFromFile(const string& filename) { return stack.loadFromFile(filename); }
};

// ======================= AdmissionQueue (max-heap) =======================
class AdmissionQueue {
private:
    vector<Student> students;

    void heapifyUp(int index) {
        if (index <= 0) return;
        int parent = (index - 1) / 2;
        if (students[index].getCGPA() > students[parent].getCGPA()) {
            swap(students[index], students[parent]);
            heapifyUp(parent);
        }
    }

    void heapifyDown(int index) {
        int n = (int)students.size();
        int leftChild = 2 * index + 1;
        int rightChild = 2 * index + 2;
        int largest = index;
        if (leftChild < n && students[leftChild].getCGPA() > students[largest].getCGPA())
            largest = leftChild;
        if (rightChild < n && students[rightChild].getCGPA() > students[largest].getCGPA())
            largest = rightChild;
        if (largest != index) {
            swap(students[index], students[largest]);
            heapifyDown(largest);
        }
    }

public:
    void enqueue(Student s) {
        students.push_back(s);
        heapifyUp((int)students.size() - 1);
    }

    bool dequeue(Student& out) {
        if (students.empty()) return false;
        out = students[0];
        students[0] = students.back();
        students.pop_back();
        if (!students.empty()) heapifyDown(0);
        return true;
    }

    bool peek(Student& out) {
        if (students.empty()) return false;
        out = students[0];
        return true;
    }

    // Is roll number ki request pehle se intezar mein hai?
    bool contains(const string& rollNumber) {
        for (size_t i = 0; i < students.size(); i++)
            if (students[i].getRollNumber() == rollNumber) return true;
        return false;
    }

    bool isEmpty() { return students.empty(); }
    int size() { return (int)students.size(); }

    // ---- File handling ----
    bool saveToFile(const string& filename) {
        ofstream out(filename.c_str());
        if (!out) return false;
        for (size_t i = 0; i < students.size(); i++)
            writeStudentLine(out, students[i]);
        return true;
    }

    int loadFromFile(const string& filename) {
        ifstream in(filename.c_str());
        if (!in) return 0;
        string line;
        int count = 0;
        while (getline(in, line)) {
            if (line.empty()) continue;
            Student s;
            if (parseStudentLine(line, s) && !contains(s.getRollNumber())) {
                enqueue(s);
                count++;
            }
        }
        return count;
    }
};

// ======================= RequestHistory (request ka status) =======================
// Har submit ki hui request yahan record hoti hai: kis user ne bheji aur ab status kya hai
// (Pending / Approved / Rejected). User "My admission requests" se dekh sakta hai.
struct RequestRecord {
    string username;
    Student student;
    string status;
};

class RequestHistory {
private:
    vector<RequestRecord> records;

public:
    void add(const string& username, const Student& s) {
        RequestRecord r;
        r.username = username;
        r.student = s;
        r.status = "Pending";
        records.push_back(r);
    }

    // Is roll number ki sabse nayi Pending request ka status badalta hai
    void setStatus(const string& rollNumber, const string& status) {
        for (size_t i = records.size(); i > 0; i--) {
            RequestRecord& r = records[i - 1];
            if (r.status == "Pending" && r.student.getRollNumber() == rollNumber) {
                r.status = status;
                return;
            }
        }
    }

    void showFor(const string& username) {
        int n = 0;
        for (size_t i = 0; i < records.size(); i++) {
            const RequestRecord& r = records[i];
            if (r.username != username) continue;
            n++;
            cout << n << ". " << r.student.getName() << " | " << r.student.getRollNumber()
                 << " | CGPA: " << fmt2(r.student.getCGPA())
                 << " | Semester: " << r.student.getSemester()
                 << " | Status: " << r.status << endl;
        }
        if (n == 0) cout << "You have not submitted any requests yet.\n";
    }

    // ---- File handling: username|name|roll|cgpa|semester|status ----
    bool saveToFile(const string& filename) {
        ofstream out(filename.c_str());
        if (!out) return false;
        for (size_t i = 0; i < records.size(); i++) {
            const RequestRecord& r = records[i];
            out << r.username << "|" << r.student.getName() << "|"
                << r.student.getRollNumber() << "|"
                << setprecision(10) << r.student.getCGPA() << "|"
                << r.student.getSemester() << "|" << r.status << "\n";
        }
        return true;
    }

    int loadFromFile(const string& filename) {
        ifstream in(filename.c_str());
        if (!in) return 0;
        string line;
        int count = 0;
        while (getline(in, line)) {
            line = trim(line);
            if (line.empty()) continue;

            vector<string> p;
            stringstream ss(line);
            string part;
            while (getline(ss, part, '|')) p.push_back(part);
            if (p.size() != 6) continue;

            try {
                RequestRecord r;
                r.username = p[0];
                r.student = Student(p[1], p[2], stod(p[3]), stoi(p[4]));
                r.status = p[5];
                records.push_back(r);
                count++;
            } catch (...) {}
        }
        return count;
    }
};

// ======================= Hash Table (login) =======================
// Chaining: ek hi slot par aane wale users ek linked list mein jur jate hain
// Password kabhi plain text mein store nahi hota: sirf salt + hash save hota hai.
// Hash mein username aur role bhi bandha hota hai (hashPasswordBound).
class UserNode {
public:
    string username;
    string salt;
    string passwordHash;
    char role;          // 'A' = admin, 'U' = user
    bool mustChange;    // true = agli login par password badalna lazmi
    bool legacy;        // true = purane file format ka hash (role ke baghair), login par upgrade hoga
    UserNode* next;

    UserNode(string u, string s, string h, char r, bool m, bool l) {
        username = u;
        salt = s;
        passwordHash = h;
        role = r;
        mustChange = m;
        legacy = l;
        next = NULL;
    }
};

class HashTable {
private:
    static const int SIZE = 11;
    UserNode* table[SIZE];

    int hashFunction(const string& key) {
        unsigned long h = 0;
        for (size_t i = 0; i < key.size(); i++)
            h = h * 31 + (unsigned char)key[i];
        return (int)(h % SIZE);
    }

    // Pehle se hash shuda data table mein daalta hai (file se load ke liye)
    bool insertHashed(const string& username, const string& salt, const string& hash,
                      char role, bool mustChange, bool legacy) {
        if (find(username) != NULL) return false;
        int idx = hashFunction(username);
        UserNode* n = new UserNode(username, salt, hash, role, mustChange, legacy);
        n->next = table[idx];     // chain ke shuru mein
        table[idx] = n;
        return true;
    }

    bool verify(UserNode* n, const string& password) {
        if (n->legacy) return hashPassword(password, n->salt) == n->passwordHash;
        return hashPasswordBound(password, n->salt, n->username, n->role) == n->passwordHash;
    }

    // Naya salt + naya hash set karta hai
    void setPassword(UserNode* n, const string& password, bool mustChange) {
        n->salt = generateSalt();
        n->passwordHash = hashPasswordBound(password, n->salt, n->username, n->role);
        n->legacy = false;
        n->mustChange = mustChange;
    }

public:
    HashTable() {
        for (int i = 0; i < SIZE; i++) table[i] = NULL;
    }

    ~HashTable() {
        for (int i = 0; i < SIZE; i++) {
            UserNode* cur = table[i];
            while (cur != NULL) {
                UserNode* t = cur;
                cur = cur->next;
                delete t;
            }
        }
    }

    // Naya user: password ko salt laga kar hash karta hai.
    // false agar username pehle se mojood hai
    bool insert(const string& username, const string& password, char role, bool mustChange = false) {
        if (find(username) != NULL) return false;
        string salt = generateSalt();
        return insertHashed(username, salt,
                            hashPasswordBound(password, salt, username, role),
                            role, mustChange, false);
    }

    UserNode* find(const string& username) {
        UserNode* cur = table[hashFunction(username)];
        while (cur != NULL) {
            if (cur->username == username) return cur;
            cur = cur->next;
        }
        return NULL;
    }

    // Sirf password check karta hai (kuch badalta nahi)
    bool checkPassword(const string& username, const string& password) {
        UserNode* n = find(username);
        return n != NULL && verify(n, password);
    }

    // Sahi username aur password par true. Role aur "password badalna lazmi hai?" bata deta hai.
    bool login(const string& username, const string& password, char& role, bool& mustChange) {
        UserNode* n = find(username);
        if (n == NULL) return false;
        if (!verify(n, password)) return false;
        if (n->legacy) setPassword(n, password, n->mustChange);   // purana hash naye scheme mein
        role = n->role;
        // Default admin password chal raha ho to hamesha badalna lazmi
        mustChange = n->mustChange || (password == DEFAULT_ADMIN_PASSWORD);
        return true;
    }

    // Password badalta hai. mustChange = true admin reset ke liye (user agli login par badlega)
    bool setUserPassword(const string& username, const string& newPassword, bool mustChange) {
        UserNode* n = find(username);
        if (n == NULL) return false;
        setPassword(n, newPassword, mustChange);
        return true;
    }

    bool deleteUser(const string& username) {
        int idx = hashFunction(username);
        UserNode* prev = NULL;
        UserNode* cur = table[idx];
        while (cur != NULL) {
            if (cur->username == username) {
                if (prev == NULL) table[idx] = cur->next;
                else prev->next = cur->next;
                delete cur;
                return true;
            }
            prev = cur;
            cur = cur->next;
        }
        return false;
    }

    // Saare users username ke order mein dikhata hai
    void listUsers() {
        vector<UserNode*> all;
        for (int i = 0; i < SIZE; i++)
            for (UserNode* cur = table[i]; cur != NULL; cur = cur->next)
                all.push_back(cur);
        // Insertion sort (users thore hote hain, isliye kaafi hai)
        for (size_t i = 1; i < all.size(); i++) {
            UserNode* key = all[i];
            size_t j = i;
            while (j > 0 && all[j - 1]->username > key->username) {
                all[j] = all[j - 1];
                j--;
            }
            all[j] = key;
        }
        if (all.empty()) {
            cout << "No users.\n";
            return;
        }
        for (size_t i = 0; i < all.size(); i++)
            cout << (i + 1) << ". " << all[i]->username << " | "
                 << (all[i]->role == 'A' ? "Admin" : "User")
                 << (all[i]->mustChange ? " | password change pending" : "") << endl;
    }

    // ---- File handling: username|salt|hash|role|mustChange ----
    bool saveToFile(const string& filename) {
        ofstream out(filename.c_str());
        if (!out) return false;
        for (int i = 0; i < SIZE; i++) {
            UserNode* cur = table[i];
            while (cur != NULL) {
                if (cur->legacy) {
                    // Abhi tak upgrade nahi hua: purane format mein hi likho
                    out << cur->username << "|" << cur->salt << "|"
                        << cur->passwordHash << "|" << cur->role << "\n";
                }
                else {
                    out << cur->username << "|" << cur->salt << "|"
                        << cur->passwordHash << "|" << cur->role << "|"
                        << (cur->mustChange ? 1 : 0) << "\n";
                }
                cur = cur->next;
            }
        }
        return true;
    }

    int loadFromFile(const string& filename) {
        ifstream in(filename.c_str());
        if (!in) return 0;
        string line;
        int count = 0;
        while (getline(in, line)) {
            line = trim(line);
            if (line.empty()) continue;

            vector<string> parts;
            stringstream ss(line);
            string part;
            while (getline(ss, part, '|')) parts.push_back(part);

            if (parts.size() == 5 && !parts[0].empty() && !parts[3].empty()) {
                // Naya format: username|salt|hash|role|mustChange
                char role = (parts[3][0] == 'A') ? 'A' : 'U';
                bool must = (parts[4] == "1");
                if (insertHashed(parts[0], parts[1], parts[2], role, must, false)) count++;
            }
            else if (parts.size() == 4 && !parts[0].empty() && !parts[3].empty()) {
                // Purana hash format: username|salt|hash|role
                // Pehli sahi login par naye (role se bandhe hue) hash mein upgrade ho jata hai
                char role = (parts[3][0] == 'A') ? 'A' : 'U';
                if (insertHashed(parts[0], parts[1], parts[2], role, false, true)) count++;
            }
            else if (parts.size() == 3 && !parts[0].empty() && !parts[2].empty()) {
                // Sab se purana format (plain password): username|password|role
                char role = (parts[2][0] == 'A') ? 'A' : 'U';
                if (insert(parts[0], parts[1], role)) count++;
            }
        }
        return count;
    }
};

// ======================= Input helpers (menu ke liye) =======================
int readChoice(const string& prompt, int lo, int hi) {
    int v;
    while (true) {
        cout << prompt;
        if (cin >> v && v >= lo && v <= hi) {
            clearLine();
            return v;
        }
        exitIfInputClosed();
        cout << "Invalid choice! Enter a number from " << lo << " to " << hi << ".\n";
        cin.clear();
        clearLine();
    }
}

// false = user ne "B" / "back" likh kar wapas jane ka kaha
bool readDouble(const string& prompt, double lo, double hi, double& out) {
    while (true) {
        string t = toLower(readLine(prompt));
        if (t == "b" || t == "back") return false;
        try {
            size_t pos = 0;
            double v = stod(t, &pos);
            if (pos == t.size() && v >= lo && v <= hi) {
                out = v;
                return true;
            }
        } catch (...) {}
        cout << "Enter a number between " << lo << " and " << hi << " (or B to go back).\n";
    }
}

// Khali input par dobara poochta hai. Caller check kare: "0" = cancel
string readToken(const string& prompt) {
    while (true) {
        string s = readLine(prompt);
        if (!s.empty()) return s;
    }
}

// Password padhta hai: typing ke waqt har character ki jagah '*' dikhata hai.
// Backspace kaam karta hai. Khali password par dobara poochta hai.
// ("0" likhne par caller cancel kar sakta hai.)
string readPassword(const string& prompt) {
    while (true) {
        cout << prompt << flush;
        string pw;

#ifdef _WIN32
        while (true) {
            int ch = _getch();
            if (ch == '\r' || ch == '\n') break;
            if (ch == 3 || ch == 26) {            // Ctrl+C / Ctrl+Z
                cout << "\nInput closed. Exiting.\n";
                exit(0);
            }
            if (ch == 8 || ch == 127) {           // Backspace
                if (!pw.empty()) {
                    pw.erase(pw.size() - 1);
                    cout << "\b \b" << flush;
                }
            }
            else if (ch == 0 || ch == 224) {      // Arrow / function keys: ignore
                _getch();
            }
            else if (ch >= 32) {
                pw += (char)ch;
                cout << '*' << flush;
            }
        }
#else
        if (!isatty(STDIN_FILENO)) {
            // Input file/pipe se aa raha hai (terminal nahi): normal line padho
            if (!getline(cin, pw)) {
                cout << "\nInput closed. Exiting.\n";
                exit(0);
            }
        }
        else {
            termios oldt, newt;
            tcgetattr(STDIN_FILENO, &oldt);
            newt = oldt;
            newt.c_lflag &= ~(ECHO | ICANON);     // echo band, key-by-key input
            tcsetattr(STDIN_FILENO, TCSANOW, &newt);
            while (true) {
                int ch = getchar();
                if (ch == EOF || ch == 4) {       // Ctrl+D
                    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
                    cout << "\nInput closed. Exiting.\n";
                    exit(0);
                }
                if (ch == '\n' || ch == '\r') break;
                if (ch == 127 || ch == 8) {       // Backspace
                    if (!pw.empty()) {
                        pw.erase(pw.size() - 1);
                        cout << "\b \b" << flush;
                    }
                }
                else if (ch >= 32) {
                    pw += (char)ch;
                    cout << '*' << flush;
                }
            }
            tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        }
#endif

        cout << "\n";
        if (!pw.empty()) return pw;
        cout << "Password cannot be empty.\n";
    }
}

// Naya password do dafa padhta hai (confirm ke saath) aur rules check karta hai.
// oldPw = purana password (naya usse alag hona chahiye; register ke liye "" dein).
// false = user ne "0" likh kar cancel kar diya
bool readNewPassword(string& out, const string& oldPw) {
    while (true) {
        string p = readPassword("New password (min 4 characters, 0 to cancel): ");
        if (p == "0") return false;
        if (p.size() < 4 || p.find('|') != string::npos) {
            cout << "Invalid password (at least 4 characters, no '|').\n";
            continue;
        }
        if (p == DEFAULT_ADMIN_PASSWORD) {
            cout << "That password is not allowed. Choose a different one.\n";
            continue;
        }
        if (p == oldPw) {
            cout << "New password must be different from the current one.\n";
            continue;
        }
        string c = readPassword("Confirm new password: ");
        if (c != p) {
            cout << "Passwords do not match. Try again.\n";
            continue;
        }
        out = p;
        return true;
    }
}

// "0" wapas aane wali value hai, caller check karega
string readRollNumber() {
    return toUpper(readToken("Enter roll number (0 to cancel): "));
}

bool confirm(const string& prompt) {
    while (true) {
        string a = toLower(readToken(prompt + " (Y/N): "));
        if (a == "y" || a == "yes") return true;
        if (a == "n" || a == "no") return false;
        cout << "Please enter Y or N.\n";
    }
}

// ======================= Save everything =======================
void saveAll(BinarySearchTree& bst, AdmissionQueue& requests,
             RequestHistory& history, HashTable& users) {
    bool ok = true;
    ok = bst.saveToFile(STUDENT_FILE) && ok;
    ok = bst.saveUndoToFile(UNDO_FILE) && ok;
    ok = requests.saveToFile(REQUEST_FILE) && ok;
    ok = history.saveToFile(HISTORY_FILE) && ok;
    ok = users.saveToFile(USER_FILE) && ok;
    if (!ok) cout << "Warning: could not save data to file!\n";
}

// ======================= Password flows =======================
// Apna password badalna (admin aur user dono). true = badal gaya, caller saveAll kare
bool changePasswordFlow(HashTable& users, const string& username) {
    cout << "\n--- Change Password ---\n";
    cout << "(Enter 0 at any prompt to cancel)\n";
    for (int attempt = 1; attempt <= 3; attempt++) {
        string oldPw = readPassword("Current password: ");
        if (oldPw == "0") {
            cout << "Cancelled.\n";
            return false;
        }
        if (!users.checkPassword(username, oldPw)) {
            cout << "Wrong password. (" << (3 - attempt) << " attempts left)\n";
            continue;
        }
        string newPw;
        if (!readNewPassword(newPw, oldPw)) {
            cout << "Cancelled.\n";
            return false;
        }
        users.setUserPassword(username, newPw, false);
        cout << "Password changed successfully.\n";
        return true;
    }
    cout << "Too many wrong attempts. Password not changed.\n";
    return false;
}

// Pehli login par (default admin ya admin ke reset ke baad) lazmi password change
bool forcePasswordChange(HashTable& users, const string& username, const string& currentPw) {
    cout << "\nYou must set a new password before continuing.\n";
    string newPw;
    if (!readNewPassword(newPw, currentPw)) return false;
    users.setUserPassword(username, newPw, false);
    cout << "Password changed successfully.\n";
    return true;
}

// ======================= Menus =======================
void filterMenu(BinarySearchTree& bst) {
    while (true) {
        cout << "\n--- Filter Students ---\n";
        cout << "1. By name\n";
        cout << "2. By CGPA range\n";
        cout << "3. CGPA greater than 3\n";
        cout << "4. By semester\n";
        cout << "0. Back\n";
        int c = readChoice("Choice: ", 0, 4);
        if (c == 0) return;
        cout << endl;
        if (c == 1) {
            string t = readToken("Enter name or part of it (0 to cancel): ");
            if (t == "0") continue;
            bst.filterByName(t);
        }
        else if (c == 2) {
            double lo, hi;
            if (!readDouble("Minimum CGPA (0 - 4, B to go back): ", 0.0, 4.0, lo)) continue;
            if (!readDouble("Maximum CGPA (0 - 4, B to go back): ", 0.0, 4.0, hi)) continue;
            if (lo > hi) swap(lo, hi);
            bst.filterByCGPA(lo, hi);
        }
        else if (c == 3) {
            bst.filterCGPAAbove(3.0);
        }
        else {
            int sem = readChoice("Enter semester (1 - 8, 0 to cancel): ", 0, 8);
            if (sem == 0) continue;
            bst.filterBySemester(sem);
        }
    }
}

void sortMenu(BinarySearchTree& bst) {
    while (true) {
        cout << "\n--- Sorted List ---\n";
        cout << "1. CGPA (highest first)\n";
        cout << "2. CGPA (lowest first)\n";
        cout << "3. Name (A to Z)\n";
        cout << "0. Back\n";
        int c = readChoice("Choice: ", 0, 3);
        if (c == 0) return;
        cout << endl;
        bst.displaySorted(c);
    }
}

void statisticsMenu(BinarySearchTree& bst) {
    while (true) {
        cout << "\n--- Statistics ---\n";
        cout << "1. Total students and average CGPA\n";
        cout << "2. Grade-wise count\n";
        cout << "3. Top 3 students\n";
        cout << "4. Semester-wise average CGPA\n";
        cout << "0. Back\n";
        int c = readChoice("Choice: ", 0, 4);
        if (c == 0) return;
        cout << endl;
        if (c == 1) bst.showSummary();
        else if (c == 2) bst.gradeWiseCount();
        else if (c == 3) bst.showTopStudents();
        else bst.showSemesterAverages();
    }
}

// Admin: sabse zyada CGPA wali request dekho aur approve ya reject karo
void admissionRequestMenu(BinarySearchTree& bst, AdmissionQueue& requests,
                          RequestHistory& history, HashTable& users) {
    while (true) {
        cout << "\n--- Admission Requests ---\n";
        Student top;
        if (!requests.peek(top)) {
            cout << "No pending requests.\n";
            return;
        }
        cout << "Pending requests: " << requests.size() << endl;
        cout << "Highest CGPA request:\n";
        top.display();
        cout << "1. Approve\n";
        cout << "2. Reject\n";
        cout << "0. Back\n";
        int c = readChoice("Choice: ", 0, 2);
        if (c == 0) return;

        Student s;
        requests.dequeue(s);
        if (c == 1) {
            if (bst.insert(s)) {
                cout << "Approved! " << s.getName() << " added to the database.\n";
                history.setStatus(s.getRollNumber(), "Approved");
            }
            else {
                cout << "Roll number " << s.getRollNumber() << " already exists. Request removed.\n";
                history.setStatus(s.getRollNumber(), "Rejected (roll number already exists)");
            }
        }
        else {
            cout << "Request rejected.\n";
            history.setStatus(s.getRollNumber(), "Rejected");
        }
        saveAll(bst, requests, history, users);
    }
}

// Admin: users ki list, password reset, account delete
void userManagementMenu(BinarySearchTree& bst, AdmissionQueue& requests,
                        RequestHistory& history, HashTable& users,
                        const string& currentUser) {
    while (true) {
        cout << "\n--- User Management ---\n";
        cout << "1. List all users\n";
        cout << "2. Reset a user's password\n";
        cout << "3. Delete a user\n";
        cout << "0. Back\n";
        int c = readChoice("Choice: ", 0, 3);
        if (c == 0) return;
        cout << endl;

        if (c == 1) {
            users.listUsers();
        }
        else if (c == 2) {
            string u = readToken("Username to reset (0 to cancel): ");
            if (u == "0") continue;
            UserNode* n = users.find(u);
            if (n == NULL) {
                cout << "User not found.\n";
            }
            else if (n->role != 'U') {
                cout << "Admin accounts cannot be reset here. Use 'Change password' from the admin menu.\n";
            }
            else {
                cout << "Set a temporary password for " << u << ":\n";
                string temp;
                if (!readNewPassword(temp, "")) {
                    cout << "Reset cancelled.\n";
                }
                else {
                    users.setUserPassword(u, temp, true);
                    cout << "Password reset. " << u << " must change it at the next login.\n";
                    saveAll(bst, requests, history, users);
                }
            }
        }
        else {
            string u = readToken("Username to delete (0 to cancel): ");
            if (u == "0") continue;
            if (u == currentUser) {
                cout << "You cannot delete your own account.\n";
            }
            else if (users.find(u) == NULL) {
                cout << "User not found.\n";
            }
            else if (confirm("Delete user '" + u + "'?")) {
                users.deleteUser(u);
                cout << "User deleted.\n";
                saveAll(bst, requests, history, users);
            }
            else {
                cout << "Delete cancelled.\n";
            }
        }
    }
}

void adminMenu(BinarySearchTree& bst, AdmissionQueue& requests, RequestHistory& history,
               HashTable& users, const string& currentUser) {
    while (true) {
        cout << "\n===== ADMIN MENU =====\n";
        cout << "1. Add student\n";
        cout << "2. Display all students\n";
        cout << "3. Display sorted list\n";
        cout << "4. Search by roll number\n";
        cout << "5. Update student\n";
        cout << "6. Delete student\n";
        cout << "7. Undo last delete\n";
        cout << "8. Filter students\n";
        cout << "9. Statistics\n";
        cout << "10. Admission requests (" << requests.size() << " pending)\n";
        cout << "11. User management\n";
        cout << "12. Change password\n";
        cout << "0. Logout\n";
        int c = readChoice("Choice: ", 0, 12);

        if (c == 0) return;

        if (c == 1) {
            Student s;
            if (!s.inputStudent()) {
                cout << "Cancelled. Back to menu.\n";
            }
            else if (bst.insert(s)) {
                cout << "Student added.\n";
                saveAll(bst, requests, history, users);
            }
            else {
                cout << "A student with roll number " << s.getRollNumber() << " already exists!\n";
            }
        }
        else if (c == 2) {
            cout << endl;
            bst.display();
        }
        else if (c == 3) {
            sortMenu(bst);
        }
        else if (c == 4) {
            string roll = readRollNumber();
            if (roll == "0") continue;
            Student s;
            if (bst.search(roll, s)) s.display();
            else cout << "Student not found.\n";
        }
        else if (c == 5) {
            string roll = readRollNumber();
            if (roll == "0") continue;
            Student s;
            if (!bst.search(roll, s)) {
                cout << "Student not found.\n";
            }
            else {
                cout << "Current record:\n";
                s.display();
                cout << "Enter the new details (roll number cannot be changed):\n";
                if (!s.updateInput()) {
                    cout << "Update cancelled. Record unchanged.\n";
                }
                else {
                    bst.update(roll, s);
                    cout << "Record updated.\n";
                    saveAll(bst, requests, history, users);
                }
            }
        }
        else if (c == 6) {
            string roll = readRollNumber();
            if (roll == "0") continue;
            Student s;
            if (!bst.search(roll, s)) {
                cout << "Student not found.\n";
            }
            else {
                s.display();
                if (confirm("Delete this student?")) {
                    bst.deleteStudent(roll);
                    cout << "Student deleted. (You can undo this from the menu.)\n";
                    saveAll(bst, requests, history, users);
                }
                else {
                    cout << "Delete cancelled.\n";
                }
            }
        }
        else if (c == 7) {
            int r = bst.undoDelete();
            if (r == 1) {
                cout << "Last deleted student restored.\n";
                saveAll(bst, requests, history, users);
            }
            else if (r == 0) cout << "Nothing to undo.\n";
            else {
                cout << "Cannot restore: a student with that roll number already exists.\n";
                saveAll(bst, requests, history, users);   // stack se entry nikal chuki hai
            }
        }
        else if (c == 8) {
            filterMenu(bst);
        }
        else if (c == 9) {
            statisticsMenu(bst);
        }
        else if (c == 10) {
            admissionRequestMenu(bst, requests, history, users);
        }
        else if (c == 11) {
            userManagementMenu(bst, requests, history, users, currentUser);
        }
        else {
            if (changePasswordFlow(users, currentUser))
                saveAll(bst, requests, history, users);
        }
    }
}

void userMenu(BinarySearchTree& bst, AdmissionQueue& requests, RequestHistory& history,
              HashTable& users, const string& currentUser) {
    while (true) {
        cout << "\n===== USER MENU =====\n";
        cout << "1. Display all students\n";
        cout << "2. Display sorted list\n";
        cout << "3. Search by roll number\n";
        cout << "4. Filter students\n";
        cout << "5. Statistics\n";
        cout << "6. Submit admission request\n";
        cout << "7. My admission requests\n";
        cout << "8. Change password\n";
        cout << "0. Logout\n";
        int c = readChoice("Choice: ", 0, 8);

        if (c == 0) return;

        if (c == 1) {
            cout << endl;
            bst.display();
        }
        else if (c == 2) {
            sortMenu(bst);
        }
        else if (c == 3) {
            string roll = readRollNumber();
            if (roll == "0") continue;
            Student s;
            if (bst.search(roll, s)) s.display();
            else cout << "Student not found.\n";
        }
        else if (c == 4) {
            filterMenu(bst);
        }
        else if (c == 5) {
            statisticsMenu(bst);
        }
        else if (c == 6) {
            cout << "Enter the details for the admission request:\n";
            Student s;
            if (!s.inputStudent()) {
                cout << "Request cancelled. Back to menu.\n";
            }
            else if (bst.exists(s.getRollNumber())) {
                cout << "A student with this roll number is already in the database.\n";
            }
            else if (requests.contains(s.getRollNumber())) {
                cout << "A request with this roll number is already pending.\n";
            }
            else {
                requests.enqueue(s);
                history.add(currentUser, s);
                cout << "Request submitted. The admin will review it.\n";
                saveAll(bst, requests, history, users);
            }
        }
        else if (c == 7) {
            cout << "\n--- My Admission Requests ---\n";
            history.showFor(currentUser);
        }
        else {
            if (changePasswordFlow(users, currentUser))
                saveAll(bst, requests, history, users);
        }
    }
}

// ======================= Login / Register =======================
void registerUser(BinarySearchTree& bst, AdmissionQueue& requests,
                  RequestHistory& history, HashTable& users) {
    cout << "\n--- Register (new user account) ---\n";
    cout << "(Enter 0 at any prompt to go back)\n";

    string u;
    while (true) {
        u = readToken("Choose a username (min 3 characters): ");
        if (u == "0") {
            cout << "Registration cancelled.\n";
            return;
        }
        if (u.size() < 3 || u.find('|') != string::npos || u.find(' ') != string::npos) {
            cout << "Invalid username (at least 3 characters, no spaces, no '|').\n";
            continue;
        }
        if (users.find(u) != NULL) {
            cout << "This username is already taken.\n";
            continue;
        }
        break;
    }

    string p;
    if (!readNewPassword(p, "")) {
        cout << "Registration cancelled.\n";
        return;
    }

    users.insert(u, p, 'U');
    saveAll(bst, requests, history, users);
    cout << "Account created. You can now log in.\n";
}

void loginUser(BinarySearchTree& bst, AdmissionQueue& requests,
               RequestHistory& history, HashTable& users) {
    cout << "\n--- Login ---\n";
    cout << "(Enter 0 at any prompt to go back)\n";
    for (int attempt = 1; attempt <= 3; attempt++) {
        string u = readToken("Username: ");
        if (u == "0") {
            cout << "Login cancelled.\n";
            return;
        }
        string p = readPassword("Password: ");
        if (p == "0") {
            cout << "Login cancelled.\n";
            return;
        }
        char role = 'U';
        bool mustChange = false;
        if (users.login(u, p, role, mustChange)) {
            if (mustChange && !forcePasswordChange(users, u, p)) {
                cout << "A new password is required to log in. Login cancelled.\n";
                saveAll(bst, requests, history, users);
                return;
            }
            saveAll(bst, requests, history, users);   // password change / hash upgrade save ho jaye
            cout << "Welcome, " << u << "!\n";
            if (role == 'A') adminMenu(bst, requests, history, users, u);
            else userMenu(bst, requests, history, users, u);
            return;
        }
        cout << "Invalid username or password. (" << (3 - attempt) << " attempts left)\n";
    }
    cout << "Too many failed attempts.\n";
}

// ======================= main =======================
int main() {
    BinarySearchTree bst;
    AdmissionQueue requests;
    RequestHistory history;
    HashTable users;

    // Purana data wapas load karo
    int students = bst.loadFromFile(STUDENT_FILE);
    bst.loadUndoFromFile(UNDO_FILE);
    int pending = requests.loadFromFile(REQUEST_FILE);
    history.loadFromFile(HISTORY_FILE);
    users.loadFromFile(USER_FILE);

    // Pehli dafa chalne par default admin account ban jata hai.
    // mustChange = true: pehli login par password badalna lazmi hai
    if (users.find("admin") == NULL) {
        users.insert("admin", DEFAULT_ADMIN_PASSWORD, 'A', true);
        cout << "Default admin account created (admin / " << DEFAULT_ADMIN_PASSWORD
             << "). You will be asked to change the password at first login.\n";
    }
    users.saveToFile(USER_FILE);

    cout << "Loaded " << students << " student(s) and " << pending << " pending request(s).\n";

    while (true) {
        cout << "\n===== STUDENT RECORDS DATABASE SYSTEM =====\n";
        cout << "1. Login\n";
        cout << "2. Register (new user)\n";
        cout << "3. Exit\n";
        int c = readChoice("Choice: ", 1, 3);

        if (c == 3) break;
        if (c == 1) loginUser(bst, requests, history, users);
        else registerUser(bst, requests, history, users);
    }

    saveAll(bst, requests, history, users);
    cout << "Data saved. Goodbye!\n";
    return 0;
}