import { useState, useEffect } from 'react'
import { GoogleOAuthProvider, useGoogleLogin } from '@react-oauth/google'
import { gapi } from 'gapi-script'
import './App.css'

// Replace with your Google OAuth Client ID from Google Cloud Console
const CLIENT_ID = import.meta.env.VITE_GOOGLE_CLIENT_ID
const API_KEY = import.meta.env.VITE_GOOGLE_API_KEY
const SCOPES = 'https://www.googleapis.com/auth/gmail.readonly'
const EMAIL_ANALYSIS_API = import.meta.env.VITE_EMAIL_ANALYSIS_API
const PHISHING_API_KEY = import.meta.env.VITE_PHISHING_API_KEY

function GmailFetcher() {
  const [user, setUser] = useState(null)
  const [emails, setEmails] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [selectedEmail, setSelectedEmail] = useState(null)
  const [emailDetails, setEmailDetails] = useState(null)
  const [analyzing, setAnalyzing] = useState(false)

  useEffect(() => {
    function start() {
      gapi.client.init({
        apiKey: API_KEY,
        clientId: CLIENT_ID,
        scope: SCOPES,
        discoveryDocs: ['https://www.googleapis.com/discovery/v1/apis/gmail/v1/rest']
      }).then(() => {
        // Check if we have a saved token in localStorage
        const savedUser = localStorage.getItem('gmail_user')
        const savedToken = localStorage.getItem('gmail_access_token')
        
        if (savedUser && savedToken) {
          const userData = JSON.parse(savedUser)
          setUser(userData)
          gapi.client.setToken({ access_token: savedToken })
        }
      })
    }
    gapi.load('client:auth2', start)
  }, [])

  const login = useGoogleLogin({
    onSuccess: async (tokenResponse) => {
      console.log('Login successful! Token response:', tokenResponse)
      try {
        const accessToken = tokenResponse.access_token
        console.log('Access token received:', accessToken ? 'Yes' : 'No')
        
        // Get user info from Google
        console.log('Fetching user info...')
        const userInfoResponse = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
          headers: { Authorization: `Bearer ${accessToken}` }
        })
        const userInfo = await userInfoResponse.json()
        console.log('User info:', userInfo)
        
        const userData = {
          email: userInfo.email,
          name: userInfo.name,
          picture: userInfo.picture
        }
        
        // Save to localStorage
        localStorage.setItem('gmail_user', JSON.stringify(userData))
        localStorage.setItem('gmail_access_token', accessToken)
        console.log('Saved to localStorage')
        
        setUser(userData)
        console.log('User state updated')
        
        // Set the OAuth access token for Gmail API calls
        gapi.client.setToken({ access_token: accessToken })
        console.log('GAPI token set')
        
        setError(null)
      } catch (err) {
        console.error('Login error:', err)
        setError('Login failed: ' + (err.message || JSON.stringify(err)))
      }
    },
    onError: (error) => {
      console.error('OAuth error:', error)
      setError('Login Failed: ' + JSON.stringify(error))
    },
    scope: SCOPES,
    flow: 'implicit'
  })

  const fetchAllEmails = async () => {
    if (!user) return
    console.log('Fetching emails for user:', user.email)
    setLoading(true)
    setError(null)
    const allMessages = []

    try {
      let pageToken = null
      let pageCount = 0
      
      do {
        pageCount++
        console.log(`Fetching page ${pageCount}...`)
        
        const response = await gapi.client.gmail.users.messages.list({
          userId: 'me',
          maxResults: 100,
          pageToken: pageToken
        })

        const messages = response.result.messages || []
        console.log(`Page ${pageCount}: Found ${messages.length} messages`)
        
        // Fetch messages in parallel batches of 10 for better performance
        const batchSize = 10
        for (let i = 0; i < messages.length; i += batchSize) {
          const batch = messages.slice(i, i + batchSize)
          console.log(`Fetching batch ${Math.floor(i/batchSize) + 1} (messages ${i + 1}-${Math.min(i + batchSize, messages.length)})`)
          
          const batchPromises = batch.map(msg => 
            gapi.client.gmail.users.messages.get({
              userId: 'me',
              id: msg.id,
              format: 'metadata',
              metadataHeaders: ['Subject', 'From', 'Date']
            })
          )
          
          const batchResults = await Promise.all(batchPromises)
          
          batchResults.forEach(fullMsg => {
            const headers = fullMsg.result.payload.headers
            const subject = headers.find(h => h.name === 'Subject')?.value || 'No Subject'
            const from = headers.find(h => h.name === 'From')?.value || 'Unknown'
            const date = headers.find(h => h.name === 'Date')?.value || ''

            allMessages.push({
              id: fullMsg.result.id,
              subject,
              from,
              date,
              snippet: fullMsg.result.snippet
            })
          })
          
          // Update UI with current progress
          setEmails([...allMessages])
        }

        pageToken = response.result.nextPageToken
        console.log(`Total messages so far: ${allMessages.length}`)
      } while (pageToken)

      console.log(`Finished! Total emails fetched: ${allMessages.length}`)
      setEmails(allMessages)
    } catch (err) {
      console.error('Error fetching emails:', err)
      console.error('Error details:', err.result)
      setError('Failed to fetch emails: ' + (err.result?.error?.message || err.message))
    } finally {
      setLoading(false)
    }
  }

  const handleEmailClick = async (email) => {
    setSelectedEmail(email)
    setAnalyzing(true)
    setEmailDetails(null)
    
    try {
      // Fetch full email details
      const fullMsg = await gapi.client.gmail.users.messages.get({
        userId: 'me',
        id: email.id,
        format: 'full'
      })
      
      const payload = fullMsg.result.payload
      const headers = payload.headers
      
      // Extract email body
      let body = ''
      if (payload.body.data) {
        body = atob(payload.body.data.replace(/-/g, '+').replace(/_/g, '/'))
      } else if (payload.parts) {
        const textPart = payload.parts.find(part => part.mimeType === 'text/plain' || part.mimeType === 'text/html')
        if (textPart && textPart.body.data) {
          body = atob(textPart.body.data.replace(/-/g, '+').replace(/_/g, '/'))
        }
      }
      
      const emailData = {
        id: email.id,
        subject: headers.find(h => h.name === 'Subject')?.value || '',
        from: headers.find(h => h.name === 'From')?.value || '',
        to: headers.find(h => h.name === 'To')?.value || '',
        date: headers.find(h => h.name === 'Date')?.value || '',
        body: body,
        snippet: fullMsg.result.snippet
      }
      
      // Send to API for analysis
      console.log('Sending email to API:', EMAIL_ANALYSIS_API)
      const response = await fetch(EMAIL_ANALYSIS_API, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${PHISHING_API_KEY}`
        },
        body: JSON.stringify(emailData)
      })
      
      const analysisResult = await response.json()
      console.log('Analysis result:', analysisResult)
      
      setEmailDetails({
        ...emailData,
        analysis: analysisResult
      })
    } catch (err) {
      console.error('Error analyzing email:', err)
      setError('Failed to analyze email: ' + err.message)
    } finally {
      setAnalyzing(false)
    }
  }

  const handleLogout = () => {
    const auth = gapi.auth2.getAuthInstance()
    if (auth) {
      auth.signOut()
    }
    
    // Clear localStorage
    localStorage.removeItem('gmail_user')
    localStorage.removeItem('gmail_access_token')
    
    setUser(null)
    setEmails([])
    setSelectedEmail(null)
    setEmailDetails(null)
  }

  const getStatusColor = (prediction) => {
    switch(prediction?.toLowerCase()) {
      case 'phish': return { bg: '#fee', border: '#f44', text: '#c00' }
      case 'suspicious': return { bg: '#fff3cd', border: '#ffc107', text: '#856404' }
      case 'safe': return { bg: '#d4edda', border: '#28a745', text: '#155724' }
      default: return { bg: '#f5f5f5', border: '#ddd', text: '#666' }
    }
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-indigo-500 via-purple-500 to-pink-500">
      <div className="p-2 sm:p-4 lg:p-6 max-w-7xl mx-auto">
        <div className="bg-white rounded-xl sm:rounded-2xl shadow-2xl p-3 sm:p-6 lg:p-8">
          <div className="flex items-center justify-between mb-4 sm:mb-6 lg:mb-8 flex-wrap gap-2 sm:gap-4">
            <h1 className="m-0 text-lg sm:text-2xl md:text-3xl lg:text-4xl font-bold bg-gradient-to-r from-indigo-600 to-purple-600 bg-clip-text text-transparent">
              🛡️ Phishing Detector
            </h1>
            {user && (
              <div className="flex items-center gap-2 flex-wrap">
                <div className="flex items-center gap-2 bg-gray-50 rounded-full px-2 py-1.5 sm:px-4 sm:py-2">
                  {user.picture && <img src={user.picture} alt="Profile" className="w-7 h-7 sm:w-9 sm:h-9 rounded-full ring-2 ring-purple-200" />}
                  <div className="text-xs sm:text-sm hidden sm:block">
                    <div className="font-semibold text-gray-800">{user.name}</div>
                    <div className="text-gray-500 text-xs">{user.email}</div>
                  </div>
                </div>
                <button onClick={handleLogout} className="px-3 py-1.5 sm:px-4 sm:py-2 bg-red-500 hover:bg-red-600 text-white rounded-lg transition-all duration-200 font-medium text-xs sm:text-sm shadow-md hover:shadow-lg">
                  Logout
                </button>
              </div>
            )}
          </div>
          
          {!user ? (
            <div className="text-center py-8 sm:py-12 md:py-16 px-4">
              <div className="text-4xl sm:text-5xl md:text-6xl mb-4 animate-pulse">🔒</div>
              <h2 className="mb-3 text-xl sm:text-2xl md:text-3xl font-bold text-gray-800">Protect Your Inbox</h2>
              <p className="text-gray-600 mb-6 text-sm sm:text-base md:text-lg">Sign in to analyze your emails for phishing threats</p>
              <button 
                onClick={() => login()}
                className="px-6 sm:px-7 md:px-8 py-2.5 sm:py-3 md:py-4 text-sm sm:text-base md:text-lg font-semibold bg-gradient-to-r from-indigo-500 to-purple-600 hover:from-indigo-600 hover:to-purple-700 text-white rounded-lg shadow-lg hover:shadow-xl transition-all duration-300 transform hover:scale-105"
              >
                🔐 Sign in with Google
              </button>
              {error && <div className="text-red-600 mt-4 sm:mt-6 p-2.5 sm:p-3 md:p-4 bg-red-50 rounded-lg border border-red-200 max-w-md mx-auto text-xs sm:text-sm">{error}</div>}
              
              <div className="mt-8 sm:mt-12 pt-6 sm:pt-8 border-t border-gray-200">
                <p className="text-gray-500 text-xs sm:text-sm">
                  Created by: <span className="font-semibold text-gray-700">Harshit Prajapat</span> & <span className="font-semibold text-gray-700">Mridul Bansal</span>
                </p>
              </div>
            </div>
          ) : (
            <div>
              <div className="mb-4 sm:mb-6 lg:mb-8">
                <button 
                  onClick={fetchAllEmails} 
                  disabled={loading}
                  className={`px-4 sm:px-5 md:px-6 py-2 sm:py-2.5 md:py-3 text-xs sm:text-sm md:text-base font-semibold rounded-lg transition-all duration-200 ${
                    loading 
                      ? 'bg-gray-300 cursor-not-allowed text-gray-600' 
                      : 'bg-gradient-to-r from-indigo-500 to-purple-600 hover:from-indigo-600 hover:to-purple-700 text-white shadow-md hover:shadow-lg transform hover:scale-105'
                  }`}
                >
                  {loading ? '⏳ Fetching...' : '📧 Fetch Gmail Messages'}
                </button>
                {emails.length > 0 && (
                  <span className="ml-2 sm:ml-3 md:ml-4 text-gray-600 font-medium text-[10px] sm:text-xs md:text-sm">
                    📊 {emails.length} emails
                  </span>
                )}
              </div>

              {error && <div className="text-red-600 mb-3 sm:mb-5 md:mb-6 p-2 sm:p-3 md:p-4 bg-red-50 rounded-lg border border-red-200 text-xs sm:text-sm">{error}</div>}

              {emails.length > 0 && (
                <div className="flex flex-col lg:flex-row gap-3 sm:gap-4 lg:gap-6 w-full">
                  <div className={`${selectedEmail ? 'hidden lg:block' : 'block'} w-full lg:w-[400px] flex-shrink-0`}>
                    <h3 className="mb-2 sm:mb-3 text-base sm:text-lg font-bold text-gray-800 flex items-center gap-2">📬 Inbox</h3>
                    <div className="h-[calc(100vh-240px)] sm:h-[calc(100vh-220px)] lg:h-[calc(100vh-200px)] overflow-y-auto overflow-x-hidden bg-gradient-to-br from-gray-50 to-gray-100 rounded-lg sm:rounded-xl p-2 sm:p-2.5 shadow-inner">
                      {emails.map(email => (
                        <div 
                          key={email.id} 
                          onClick={() => handleEmailClick(email)}
                          className={`p-2.5 sm:p-3 md:p-4 mb-2 rounded-lg cursor-pointer transition-all duration-200 active:scale-98 ${
                            selectedEmail?.id === email.id 
                              ? 'bg-gradient-to-r from-indigo-50 to-purple-50 border-2 border-indigo-400 shadow-md' 
                              : 'bg-white border border-gray-200 active:border-indigo-300 shadow-sm'
                          }`}
                        >
                          <div className="text-xs sm:text-sm font-semibold text-gray-800 mb-1 truncate leading-tight">
                            {email.subject || '(No Subject)'}
                          </div>
                          <div className="text-[11px] sm:text-xs text-gray-600 mb-1 truncate leading-tight">
                            {email.from.split('<')[0].trim() || email.from}
                          </div>
                          <div className="text-[10px] sm:text-xs text-gray-400 line-clamp-2 leading-snug">
                            {email.snippet}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                  
                  {selectedEmail && (
                    <div className="bg-gradient-to-br from-gray-50 to-white rounded-lg sm:rounded-xl p-3 sm:p-4 md:p-5 h-[calc(100vh-240px)] sm:h-[calc(100vh-220px)] lg:h-[calc(100vh-200px)] overflow-y-auto overflow-x-hidden shadow-xl relative w-full flex-1">
                      <button 
                        onClick={() => setSelectedEmail(null)} 
                        className="sticky top-0 float-right bg-indigo-500 hover:bg-indigo-600 active:bg-indigo-700 text-white rounded-full w-8 h-8 sm:w-9 sm:h-9 md:w-10 md:h-10 flex items-center justify-center shadow-lg transition-all duration-200 active:scale-95 text-sm sm:text-base md:text-lg z-20 lg:hidden mb-2"
                      >
                        ←
                      </button>
                      {analyzing ? (
                        <div className="text-center py-8 sm:py-10 md:py-12 clear-both">
                          <div className="text-3xl sm:text-4xl md:text-5xl mb-3 sm:mb-4 animate-bounce">🔍</div>
                          <div className="text-base sm:text-lg md:text-xl font-semibold text-indigo-600 animate-pulse">Analyzing email...</div>
                        </div>
                      ) : emailDetails ? (
                        <div className="clear-both">
                          {emailDetails.analysis && (
                            <div 
                              className="mb-3 sm:mb-4 md:mb-5 lg:mb-6 p-2.5 sm:p-4 md:p-5 lg:p-6 rounded-lg sm:rounded-xl shadow-lg border-2"
                              style={{ 
                                background: getStatusColor(emailDetails.analysis.prediction).bg, 
                                borderColor: getStatusColor(emailDetails.analysis.prediction).border
                              }}
                            >
                              <div className="flex items-center gap-2 sm:gap-3 md:gap-4 mb-2 sm:mb-3 md:mb-4 flex-wrap">
                                <div className="text-xl sm:text-2xl md:text-3xl lg:text-4xl">
                                  {emailDetails.analysis.prediction?.toLowerCase() === 'safe' ? '✅' : 
                                   emailDetails.analysis.prediction?.toLowerCase() === 'phish' ? '🚨' : '⚠️'}
                                </div>
                                <div>
                                  <div 
                                    className="text-base sm:text-lg md:text-xl lg:text-2xl font-bold uppercase"
                                    style={{ color: getStatusColor(emailDetails.analysis.prediction).text }}
                                  >
                                    {emailDetails.analysis.prediction || 'Unknown'}
                                  </div>
                                  <div 
                                    className="text-[10px] sm:text-xs md:text-sm opacity-80"
                                    style={{ color: getStatusColor(emailDetails.analysis.prediction).text }}
                                  >
                                    Confidence: {emailDetails.analysis.confidence && !isNaN(emailDetails.analysis.confidence) 
                                      ? (emailDetails.analysis.confidence * 100).toFixed(1) 
                                      : '0'}%
                                  </div>
                                </div>
                              </div>
                              
                              {emailDetails.analysis.top_reasons && emailDetails.analysis.top_reasons.length > 0 && (
                                <div>
                                  <div 
                                    className="text-[11px] sm:text-xs md:text-sm font-semibold mb-1.5 sm:mb-2"
                                    style={{ color: getStatusColor(emailDetails.analysis.prediction).text }}
                                  >
                                    Key Findings:
                                  </div>
                                  <ul 
                                    className="m-0 pl-4 sm:pl-5 text-[10px] sm:text-xs md:text-sm space-y-0.5 sm:space-y-1"
                                    style={{ color: getStatusColor(emailDetails.analysis.prediction).text }}
                                  >
                                    {emailDetails.analysis.top_reasons.map((reason, idx) => (
                                      <li key={idx}>{reason}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                            </div>
                          )}
                          
                          <div className="bg-white rounded-lg sm:rounded-xl p-2.5 sm:p-4 md:p-5 lg:p-6 shadow-lg border border-gray-100">
                            <h3 className="mt-0 mb-2 sm:mb-3 md:mb-4 lg:mb-6 text-sm sm:text-base md:text-lg lg:text-xl font-bold text-gray-800 flex items-center gap-2">📧 Email Details</h3>
                            
                            <div className="mb-2 sm:mb-3 md:mb-4 pb-2 sm:pb-3 md:pb-4 border-b border-gray-200">
                              <div className="text-[9px] sm:text-[10px] md:text-xs text-gray-500 mb-0.5 font-medium uppercase tracking-wide">Subject</div>
                              <div className="text-[11px] sm:text-xs md:text-sm lg:text-base font-semibold text-gray-800 break-words">{emailDetails.subject}</div>
                            </div>
                            
                            <div className="mb-2 sm:mb-3 md:mb-4 pb-2 sm:pb-3 md:pb-4 border-b border-gray-200">
                              <div className="text-[9px] sm:text-[10px] md:text-xs text-gray-500 mb-0.5 font-medium uppercase tracking-wide">From</div>
                              <div className="text-[10px] sm:text-[11px] md:text-xs lg:text-sm text-gray-700 break-all">{emailDetails.from}</div>
                            </div>
                            
                            <div className="mb-2 sm:mb-3 md:mb-4 pb-2 sm:pb-3 md:pb-4 border-b border-gray-200">
                              <div className="text-[9px] sm:text-[10px] md:text-xs text-gray-500 mb-0.5 font-medium uppercase tracking-wide">To</div>
                              <div className="text-[10px] sm:text-[11px] md:text-xs lg:text-sm text-gray-700 break-all">{emailDetails.to}</div>
                            </div>
                            
                            <div className="mb-2 sm:mb-3 md:mb-4 lg:mb-6">
                              <div className="text-[9px] sm:text-[10px] md:text-xs text-gray-500 mb-0.5 font-medium uppercase tracking-wide">Date</div>
                              <div className="text-[10px] sm:text-[11px] md:text-xs lg:text-sm text-gray-700">{emailDetails.date}</div>
                            </div>
                            
                            <div>
                              <div className="text-[9px] sm:text-[10px] md:text-xs text-gray-500 mb-1 sm:mb-1.5 md:mb-2 font-medium uppercase tracking-wide">Email Body</div>
                              <div 
                                className="text-[10px] sm:text-[11px] md:text-xs lg:text-sm p-2 sm:p-3 md:p-4 bg-white rounded-md sm:rounded-lg max-h-[200px] sm:max-h-[300px] md:max-h-[400px] overflow-auto text-gray-800 leading-relaxed shadow-inner border border-gray-200"
                                dangerouslySetInnerHTML={{ __html: emailDetails.body || emailDetails.snippet || 'No content available' }}
                              />
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div className="text-center py-8 sm:py-10 md:py-12 text-gray-500 clear-both">
                          <div className="animate-spin text-2xl sm:text-3xl md:text-4xl mb-2">⏳</div>
                          <div className="text-xs sm:text-sm">Loading email details...</div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

function App() {
  return (
    <GoogleOAuthProvider clientId={CLIENT_ID}>
      <GmailFetcher />
    </GoogleOAuthProvider>
  )
}

export default App
